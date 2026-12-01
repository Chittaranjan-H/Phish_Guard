package phishguard.service;

/**
 * Thrown when user-provided URL input fails validation.
 */
public class InvalidUrlException extends Exception {

    public InvalidUrlException(String message) {
        super(message);
    }

    public InvalidUrlException(String message, Throwable cause) {
        super(message, cause);
    }
}
