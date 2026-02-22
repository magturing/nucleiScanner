class ScannerError(Exception):
    """Base exception for scanner failures."""


class ConfigError(ScannerError):
    """Raised when configuration is invalid."""


class InputValidationError(ScannerError):
    """Raised when user input fails strict validation."""


class NucleiExecutionError(ScannerError):
    """Raised when nuclei execution fails."""


class AIProcessingError(ScannerError):
    """Raised when AI enrichment fails."""
