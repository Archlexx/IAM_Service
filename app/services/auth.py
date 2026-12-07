from app.services.interfaces.auth import IAuthService
from app.db.unit_of_work import UnitOfWorkFactory
from app.core.config import settings
from app.core.enums import AuditEventType, AuditOutcome
from app.core.exceptions import DomainError, NotFoundError, TooManyRequestsError, UnauthorizedError
from app.core.logging_config import _request_id_ctx
from app.schemas.user import UserRead
from app.schemas.audit import AuditEventCreate
from app.schemas.session import SessionRead
from app.core.security import (
    verify_password,
    burn_password_check,
    create_user_access_token,
    create_client_access_token,
    generate_raw_refresh_token,
    hash_refresh_token,
    refresh_token_expiry_datetime,
)
import hmac
import logging
from typing import List, Optional
from uuid import UUID
from app.repositories.interfaces.user import IUserRepository
from app.repositories.interfaces.refresh_token import IRefreshTokenRepository
from app.repositories.interfaces.client import IClientRepository
from app.repositories.interfaces.auth import IAuthRepository
from app.repositories.interfaces.audit import IAuditRepository
from app.schemas.auth import TokenPair, UserAndToken
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)


class AuthService(IAuthService):

    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        user_repo: IUserRepository,
        refresh_token_repo: IRefreshTokenRepository,
        client_repo: IClientRepository,
        auth_repo: IAuthRepository,
        audit_repo: Optional[IAuditRepository] = None,
    ):

        self.uow_factory = uow_factory
        self.user_repo = user_repo
        self.refresh_repo = refresh_token_repo
        self.client_repo = client_repo
        self.auth_repo = auth_repo
        self.audit_repo = audit_repo

    async def _audit(
        self,
        db,
        event_type: AuditEventType,
        outcome: AuditOutcome,
        *,
        actor_type: Optional[str] = None,
        actor_id: Optional[UUID] = None,
        subject_id: Optional[UUID] = None,
        ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        details: Optional[dict] = None,
    ) -> None:
        """Append an audit event to the current unit of work (committed with it)."""

        if self.audit_repo is None or not settings.AUDIT_ENABLED:
            return
        await self.audit_repo.add(
            db,
            AuditEventCreate(
                event_type=event_type.value,
                outcome=outcome.value,
                actor_type=actor_type,
                actor_id=actor_id,
                subject_id=subject_id,
                ip=ip,
                user_agent=user_agent,
                request_id=_request_id_ctx.get(None),
                details=details,
            ),
        )

    @staticmethod
    def _active_lock(user) -> Optional[datetime]:
        locked_until = getattr(user, "locked_until", None)
        if locked_until is None:
            return None
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        return locked_until if locked_until > datetime.now(timezone.utc) else None

    @staticmethod
    def _locked_error(locked_until: datetime) -> TooManyRequestsError:
        retry_after = int((locked_until - datetime.now(timezone.utc)).total_seconds()) + 1
        return TooManyRequestsError("Too many failed login attempts. Try again later.", retry_after=retry_after)

    async def login(self, email: str, password: str, ip: str = None, user_agent: str = None) -> UserAndToken:
        """Authenticate a user and return user + tokens.

        Failures are committed (counters, lock, audit) before raising, since the unit of work rolls back on errors.
        """

        # 0. Log the attempt
        logger.info("Login user", extra={"email": email, "ip": ip})

        failure: Optional[Exception] = None
        result: Optional[UserAndToken] = None

        async with self.uow_factory() as db:

            # 1. Get user by email
            user = await self.user_repo.read_by_email(db, email)
            locked_until = self._active_lock(user) if user else None

            async def audit(event_type: AuditEventType, outcome: AuditOutcome, details: dict) -> None:
                await self._audit(
                    db,
                    event_type,
                    outcome,
                    actor_type="user" if user else "anonymous",
                    actor_id=user.id if user else None,
                    subject_id=user.id if user else None,
                    ip=ip,
                    user_agent=user_agent,
                    details=details,
                )

            if not user:
                # Same cost as a real check so response time does not reveal whether the account exists
                burn_password_check(password)
                await audit(AuditEventType.LOGIN_FAILED, AuditOutcome.FAILURE, {"reason": "unknown_account"})
                failure = UnauthorizedError("Invalid credentials")

            # 2. Reject while temporarily locked (without evaluating the password)
            elif locked_until:
                await audit(AuditEventType.LOGIN_BLOCKED, AuditOutcome.FAILURE, {"until": locked_until.isoformat()})
                failure = self._locked_error(locked_until)

            # 3. Verify password, counting failures towards the lockout threshold
            elif not verify_password(password, user.hashed_password):
                attempts, new_lock = await self.user_repo.register_failed_login(
                    db,
                    user.id,
                    max_attempts=settings.LOGIN_MAX_FAILED_ATTEMPTS,
                    lockout=timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES),
                )
                await audit(
                    AuditEventType.LOGIN_FAILED, AuditOutcome.FAILURE, {"reason": "bad_password", "attempt": attempts}
                )
                if new_lock:
                    logger.warning("Account temporarily locked", extra={"request_by_user_id": user.id})
                    await audit(AuditEventType.ACCOUNT_LOCKED, AuditOutcome.SUCCESS, {"until": new_lock.isoformat()})
                failure = UnauthorizedError("Invalid credentials")

            # 4. Check if user is active
            elif user.is_active is False:
                await audit(AuditEventType.LOGIN_FAILED, AuditOutcome.FAILURE, {"reason": "disabled"})
                failure = UnauthorizedError("User account is disabled, contact with the administrator")

            else:
                result = await self._issue_session(db, user.id, ip=ip, user_agent=user_agent)
                await audit(AuditEventType.LOGIN_SUCCEEDED, AuditOutcome.SUCCESS, {"session": str(result.token.jti)})

        if failure is not None:
            raise failure

        logger.info("Login successful", extra={"request_by_user_id": result.user.id})
        return result

    async def _issue_session(self, db, user_id: UUID, ip: str = None, user_agent: str = None) -> UserAndToken:
        """Create access token + new refresh token (new session) for a verified user."""

        # 1. Update last_login (also clears failed-login counters)
        await self.user_repo.update_last_login(db, user_id)

        # 2. Get updated user data to have permissions/roles
        user = await self.auth_repo.get_user_for_auth(db, user_id)

        user_permissions = {perm.name for role in user.roles for perm in getattr(role, "permissions", [])}

        # 3. Create access token
        access_token_pair = create_user_access_token(
            subject=str(user.id),
            permissions=sorted(user_permissions),
            is_superuser=user.is_superuser,
            require_password_change=user.require_password_change,
        )
        logger.info("Access token created", extra={"request_by_user_id": user.id})

        # 4. Generate refresh token (raw + jti) and store only its HMAC
        raw_refresh_token, jti_refresh_token = generate_raw_refresh_token()
        await self.refresh_repo.create_refresh_token(
            db,
            jti=jti_refresh_token,
            user_id=user.id,
            hashed_token=hash_refresh_token(raw_refresh_token),
            expires_at=refresh_token_expiry_datetime(),
            client_ip=ip,
            user_agent=user_agent,
        )

        tokens = TokenPair(
            access_token=access_token_pair.access_token,
            refresh_token=raw_refresh_token,
            jti=jti_refresh_token,
            expires_in=access_token_pair.expires_in,
        )
        return UserAndToken(user=UserRead.model_validate(user), token=tokens)

    async def refresh_with_refresh_token(
        self, presented_raw: str, presented_jti: UUID | None, ip: str = None, user_agent: str = None
    ) -> UserAndToken:
        """Rotate refresh token and issue new access token.

        Presenting a revoked/expired/mismatching token revokes every session of the user (reuse detection);
        that revocation is committed before the error is raised.
        """

        failure: Optional[Exception] = None
        result: Optional[UserAndToken] = None

        async with self.uow_factory() as db:

            # If a JTI was provided, prefer lookup by JTI (efficient). Otherwise,
            # lookup by the hashed token value.
            token_row = None
            if presented_jti:
                token_row = await self.refresh_repo.get_refresh_token_by_jti(db, presented_jti)
            else:
                presented_hashed = hash_refresh_token(presented_raw)
                token_row = await self.refresh_repo.get_by_token_hash(db, presented_hashed)

            if not token_row:
                raise DomainError("Invalid refresh token")

            # Check expired or revoked
            now = datetime.now(timezone.utc)
            token_expires = token_row.expires_at
            if token_expires.tzinfo is None:
                token_expires = token_expires.replace(tzinfo=timezone.utc)

            presented_hashed = hash_refresh_token(presented_raw)

            if token_row.revoked or token_expires < now:
                failure = DomainError("Refresh token invalid or expired")
                reason = "revoked" if token_row.revoked else "expired"
            elif not hmac.compare_digest(presented_hashed, token_row.hashed_token):
                failure = DomainError("Refresh token invalid (hash mismatch)")
                reason = "hash_mismatch"

            if failure is not None:
                await self.refresh_repo.revoke_all_refresh_tokens_for_user(db, token_row.user_id)
                await self._audit(
                    db,
                    AuditEventType.REFRESH_REUSE_DETECTED,
                    AuditOutcome.FAILURE,
                    actor_type="user",
                    actor_id=token_row.user_id,
                    subject_id=token_row.user_id,
                    ip=ip,
                    user_agent=user_agent,
                    details={"reason": reason, "session": str(token_row.jti)},
                )
            else:
                # OK -> Rotate refresh token: create a new raw + jti and save, mark old revoked->replaced_by
                new_raw, new_jti = generate_raw_refresh_token()
                await self.refresh_repo.create_refresh_token(
                    db,
                    jti=new_jti,
                    user_id=token_row.user_id,
                    hashed_token=hash_refresh_token(new_raw),
                    expires_at=refresh_token_expiry_datetime(),
                    client_ip=ip,
                    user_agent=user_agent,
                )
                await self.refresh_repo.mark_refresh_token_replaced(db, old_jti=token_row.jti, new_jti=new_jti)

                # Get updated user data to have permissions/roles
                user = await self.auth_repo.get_user_for_auth(db, token_row.user_id)

                user_permissions = {perm.name for role in user.roles for perm in getattr(role, "permissions", [])}

                token_info = create_user_access_token(
                    subject=str(user.id),
                    permissions=sorted(user_permissions),
                    is_superuser=user.is_superuser,
                    require_password_change=user.require_password_change,
                )

                await self.refresh_repo.update_refresh_token_last_used(db, jti=new_jti, used_at=now)

                result = UserAndToken(
                    user=UserRead.model_validate(user),
                    token=TokenPair(
                        access_token=token_info.access_token,
                        refresh_token=new_raw,
                        jti=new_jti,
                        expires_in=token_info.expires_in,
                    ),
                )

        if failure is not None:
            raise failure
        return result

    async def logout(self, user_id: UUID, jti: UUID):
        """Logout the user from the token given"""

        # 0. Log the attempt
        logger.info(
            "Logout user",
            extra={
                "request_by_user_id": user_id,
            },
        )

        async with self.uow_factory() as db:

            # 1. Check user exists
            user = await self.user_repo.read_by_id(db, user_id)
            if not user:
                raise NotFoundError(f"User {user_id} not found")

            # 2️. Get refresh token
            token = await self.refresh_repo.get_refresh_token_by_jti(db, jti)
            if not token:
                raise NotFoundError(f"Refresh token {jti} not found")

            # 3️. Ensure token belongs to the same user
            if token.user_id != user.id:
                raise DomainError("Token does not belong to this user")

            # 4️. Check if token already revoked
            if token.revoked:
                logger.warning(
                    "Attempted to revoke already revoked token",
                    extra={"request_by_user_id": user.id, "jti": jti},
                )

            # 5. Revoke refresh token
            await self.refresh_repo.revoke_refresh_token(db, jti)
            await self._audit(
                db,
                AuditEventType.LOGOUT,
                AuditOutcome.SUCCESS,
                actor_type="user",
                actor_id=user.id,
                subject_id=user.id,
                details={"session": str(jti)},
            )

            # 6️. Log successful logout
            logger.info(
                "User logged out: refresh token revoked",
                extra={"request_by_user_id": user.id, "jti": jti},
            )

    async def revoke_refresh_token_by_jti(self, jti: UUID) -> None:
        """
        Revokes a refresh token using only its JTI
        Used when access token is expired and user_id is unknown
        """

        # 0. Log the attempt
        logger.info(
            "Start revoke refresh token by JTI",
            extra={
                "refresh_jti": jti,
            },
        )

        async with self.uow_factory() as db:

            # 1. Check refresh token exists
            token = await self.refresh_repo.get_refresh_token_by_jti(db, jti)

            if not token:
                logger.info("Refresh token given not found")
                return

            # 2. If revoked, dont do anything
            if token.revoked:
                logger.info(
                    "Token given was already revoked", extra={"request_by_user_id": token.user_id, "jti": token.jti}
                )
                return

            # 3. Revoke refresh token
            await self.refresh_repo.revoke_refresh_token(db, jti)

            # 4. Log successful logout
            logger.info(
                "Refresh token revoked by JTI",
                extra={"request_by_user_id": token.user_id, "jti": jti},
            )

    async def logout_all_devices(self, user_id: UUID):
        """Revoke all the refresh tokens for a given user (log out from all devices)"""

        # 0. Log the attempt
        logger.info(
            "Log out from all devices",
            extra={
                "request_by_user_id": user_id,
            },
        )

        async with self.uow_factory() as db:

            # 1. Check user exists
            user = await self.user_repo.read_by_id(db, user_id)
            if not user:
                raise NotFoundError(f"User {user_id} not found")

            # 2. Log out
            await self.refresh_repo.revoke_all_refresh_tokens_for_user(db, user_id)
            await self._audit(
                db,
                AuditEventType.LOGOUT_ALL,
                AuditOutcome.SUCCESS,
                actor_type="user",
                actor_id=user_id,
                subject_id=user_id,
            )

            # 3. Log successful logout
            logger.info("Successful log out from all devices", extra={"request_by_user_id": user_id})

    async def revoke_refresh_token_by_raw(self, raw_token: str):
        """
        Revokes a refresh token using only its raw token value
        """

        # 0. Log the attempt
        logger.info("Start revoke refresh token by RAW")

        async with self.uow_factory() as db:

            # 1. Hash raw token and check if exists
            hashed = hash_refresh_token(raw_token)

            token = await self.refresh_repo.get_by_token_hash(db, hashed)
            if not token:
                logger.info("Refresh token given not found")
                return

            # 2. If revoked, dont do anything
            if token.revoked:
                logger.info(
                    "Token given was already revoked", extra={"request_by_user_id": token.user_id, "jti": token.jti}
                )
                return

            # 3. Revoke refresh token
            await self.refresh_repo.revoke_refresh_token(db, token.jti)

            # 4. Log successful revoke
            logger.info(
                "Refresh token revoked by RAW",
                extra={"request_by_user_id": token.user_id, "jti": token.jti},
            )

    async def client_credentials(self, client_id: UUID, client_secret: str) -> TokenPair:
        """
        Validate client_id/secret and issue an access token.
        """

        # 0. Log the attempt
        logger.info("Client credentials attempt", extra={"client_id": str(client_id)})

        async with self.uow_factory() as db:

            # 1. Use ClientRepository to find client
            client = await self.client_repo.read_by_clientid(db, client_id)
            failure: Optional[Exception] = None

            # 2. Validate client existence and active status
            if not client:
                burn_password_check(client_secret)
                failure, reason = UnauthorizedError("Invalid client credentials"), "unknown_client"
            elif not client.is_active:
                logger.info("Client not active", extra={"client_id": str(client_id)})
                failure = UnauthorizedError("Client account is disabled, contact with the administrator")
                reason = "disabled"

            # 3. Verify secret
            elif not verify_password(client_secret, client.hashed_secret):
                logger.info("Invalid secret", extra={"client_id": str(client_id)})
                failure, reason = UnauthorizedError("Invalid client credentials"), "bad_secret"

            if failure is not None:
                await self._audit(
                    db,
                    AuditEventType.CLIENT_AUTH_FAILED,
                    AuditOutcome.FAILURE,
                    actor_type="client",
                    actor_id=client.id if client else None,
                    details={"reason": reason, "client_id": str(client_id)},
                )
            else:
                # 4. Get permissions
                permissions = sorted(p.name for p in client.permissions) if client.permissions else []

                # 5. Create access token
                token_info = create_client_access_token(subject=str(client.id), permissions=permissions)

                token_pair = TokenPair(
                    access_token=token_info.access_token,
                    refresh_token=None,
                    jti=token_info.jti,
                    expires_in=token_info.expires_in,
                )
                await self._audit(
                    db,
                    AuditEventType.CLIENT_AUTH_SUCCEEDED,
                    AuditOutcome.SUCCESS,
                    actor_type="client",
                    actor_id=client.id,
                )

        if failure is not None:
            raise failure

        logger.info("Client authentication successful", extra={"token_type": token_pair.token_type})
        return token_pair

    # region Sessions

    async def list_sessions(self, user_id: UUID, current_jti: Optional[UUID] = None) -> List[SessionRead]:
        """Live sessions of a user, newest first."""

        async with self.uow_factory() as db:
            rows = await self.refresh_repo.list_active_for_user(db, user_id)
            return [
                SessionRead(
                    id=row.jti,
                    issued_at=row.issued_at,
                    last_used_at=row.last_used_at,
                    expires_at=row.expires_at,
                    ip=row.ip,
                    user_agent=row.user_agent,
                    current=current_jti is not None and row.jti == current_jti,
                )
                for row in rows
            ]

    async def revoke_session(self, user_id: UUID, session_id: UUID, actor_id: Optional[UUID] = None) -> None:
        """Revoke one session of `user_id`. Unknown or foreign sessions are reported as not found."""

        async with self.uow_factory() as db:
            token = await self.refresh_repo.get_refresh_token_by_jti(db, session_id)
            if not token or token.user_id != user_id or token.revoked:
                raise NotFoundError("Session not found")

            await self.refresh_repo.revoke_refresh_token(db, session_id)
            await self._audit(
                db,
                AuditEventType.SESSION_REVOKED,
                AuditOutcome.SUCCESS,
                actor_type="user",
                actor_id=actor_id or user_id,
                subject_id=user_id,
                details={"session": str(session_id)},
            )

    async def revoke_all_sessions(self, user_id: UUID, actor_id: UUID) -> None:
        """Administrative "sign out everywhere" for another user."""

        async with self.uow_factory() as db:
            if not await self.user_repo.read_by_id(db, user_id):
                raise NotFoundError(f"User {user_id} not found")

            await self.refresh_repo.revoke_all_refresh_tokens_for_user(db, user_id)
            await self._audit(
                db,
                AuditEventType.LOGOUT_ALL,
                AuditOutcome.SUCCESS,
                actor_type="user",
                actor_id=actor_id,
                subject_id=user_id,
            )

    async def unlock_account(self, user_id: UUID, actor_id: UUID) -> None:
        """Clear a temporary login lock before it expires."""

        async with self.uow_factory() as db:
            if not await self.user_repo.read_by_id(db, user_id):
                raise NotFoundError(f"User {user_id} not found")

            await self.user_repo.unlock(db, user_id)
            await self._audit(
                db,
                AuditEventType.ACCOUNT_UNLOCKED,
                AuditOutcome.SUCCESS,
                actor_type="user",
                actor_id=actor_id,
                subject_id=user_id,
            )

    # endregion Sessions
