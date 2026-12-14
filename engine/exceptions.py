class AppError(Exception):
    status = 500
    extra: dict = {}


class InvalidInputError(AppError, ValueError):
    status = 400


class NotFoundError(AppError):
    status = 404


class CVENotFoundError(NotFoundError):
    pass


class LLMError(AppError):
    status = 502


class LLMUnavailableError(LLMError):
    status = 503


class LLMInvalidResponseError(LLMError):
    status = 502
