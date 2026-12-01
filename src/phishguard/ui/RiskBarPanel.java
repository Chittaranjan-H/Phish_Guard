package phishguard.ui;

import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import javax.swing.JPanel;
import phishguard.model.RiskLevel;

/**
 * Custom Swing panel that renders a color-coded visual risk meter (0-100).
 */
public class RiskBarPanel extends JPanel {

    private static final Color TRACK_COLOR = new Color(226, 232, 240);
    private static final Color BORDER_COLOR = new Color(203, 213, 225);
    private static final Color LOW_COLOR = new Color(22, 163, 74);
    private static final Color MEDIUM_COLOR = new Color(234, 88, 12);
    private static final Color HIGH_COLOR = new Color(220, 38, 38);
    private static final Color TEXT_DARK = new Color(15, 23, 42);
    private static final Color TEXT_MUTED = new Color(100, 116, 139);

    private int score = 0;
    private RiskLevel riskLevel = RiskLevel.LOW;
    private boolean active = false;

    public RiskBarPanel() {
        setPreferredSize(new Dimension(400, 34));
        setMinimumSize(new Dimension(200, 34));
        setOpaque(false);
    }

    /**
     * Updates the visual bar with a new score and risk classification.
     */
    public void setRisk(int score, RiskLevel riskLevel) {
        this.score = Math.max(0, Math.min(100, score));
        this.riskLevel = riskLevel == null ? RiskLevel.LOW : riskLevel;
        this.active = true;
        repaint();
    }

    /**
     * Resets the bar to its idle state when no valid URL is currently displayed.
     */
    public void reset() {
        this.score = 0;
        this.riskLevel = RiskLevel.LOW;
        this.active = false;
        repaint();
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

            int width = getWidth() - 2;
            int height = getHeight() - 2;
            int arc = 14;

            // Draw background track
            g2.setColor(TRACK_COLOR);
            g2.fillRoundRect(1, 1, width, height, arc, arc);

            if (active && score > 0) {
                int fillWidth = (int) Math.round((score / 100.0) * width);
                fillWidth = Math.max(fillWidth, arc);
                g2.setColor(getColorForRisk(riskLevel));
                g2.fillRoundRect(1, 1, fillWidth, height, arc, arc);
            } else if (active) {
                // Draw a small green indicator at the left edge for a valid 0-score URL
                g2.setColor(LOW_COLOR);
                g2.fillRoundRect(1, 1, 10, height, 10, 10);
            }

            // Draw subtle outer border
            g2.setColor(BORDER_COLOR);
            g2.drawRoundRect(1, 1, width, height, arc, arc);

            // Draw centered status text
            String labelText = active
                    ? "Risk Score: " + score + " / 100 (" + riskLevel.getDisplayName() + ")"
                    : "Ready — Enter or paste a URL to inspect";

            g2.setFont(new Font("SansSerif", Font.BOLD, 12));
            FontMetrics metrics = g2.getFontMetrics();
            int textWidth = metrics.stringWidth(labelText);
            int textX = (getWidth() - textWidth) / 2;
            int textY = ((getHeight() - metrics.getHeight()) / 2) + metrics.getAscent();

            // Draw a subtle high-contrast pill behind the label so it stays crisp across the bar edge
            int pillPadX = 10;
            int pillPadY = 3;
            int pillX = textX - pillPadX;
            int pillY = ((getHeight() - metrics.getHeight()) / 2) - pillPadY;
            int pillW = textWidth + (pillPadX * 2);
            int pillH = metrics.getHeight() + (pillPadY * 2);
            g2.setColor(new Color(255, 255, 255, 225));
            g2.fillRoundRect(pillX, pillY, pillW, pillH, 12, 12);

            g2.setColor(active ? TEXT_DARK : TEXT_MUTED);
            g2.drawString(labelText, textX, textY);
        } finally {
            g2.dispose();
        }
    }

    /**
     * Maps a RiskLevel to its standard Green/Orange/Red indicator color.
     */
    public static Color getColorForRisk(RiskLevel level) {
        if (level == RiskLevel.HIGH) {
            return HIGH_COLOR;
        }
        if (level == RiskLevel.MEDIUM) {
            return MEDIUM_COLOR;
        }
        return LOW_COLOR;
    }
}
