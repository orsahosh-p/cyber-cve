from engine.exceptions import AppError


class AuthError(AppError):
    status = 401


class TwoFactorRequired(AuthError):
    extra = {"two_factor": True}


class ForbiddenError(AppError):
    status = 403


class ConflictError(AppError):
    status = 409


class QuotaExceededError(AppError):
    status = 429


class RateLimitError(AppError):
    status = 429

    def __init__(self, retry_after: int):
        super().__init__(f"Too many requests, retry in {retry_after} s")
        self.retry_after = retry_after


class BillingUnavailableError(AppError):
    status = 503
