class ApiError(Exception):
    """An error the API reports as {"error": code, "detail": text}."""

    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
