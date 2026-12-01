package phishguard;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import phishguard.ui.MainFrame;

/**
 * Application entry point for PhishGuard.
 */
public class Main {

    public static void main(String[] args) {
        configureLookAndFeel();

        // Start all Swing GUI creation on the Event Dispatch Thread
        SwingUtilities.invokeLater(() -> {
            MainFrame frame = new MainFrame();
            frame.setVisible(true);
        });
    }

    private static void configureLookAndFeel() {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ex) {
            // Fall back to default Swing look and feel if system look and feel is unavailable
            System.err.println("Using default Swing look and feel: " + ex.getMessage());
        }
    }
}