package phishguard.ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import phishguard.model.RiskLevel;
import phishguard.model.ScanResult;
import phishguard.service.HistoryManager;
import phishguard.service.InvalidUrlException;
import phishguard.service.UrlAnalyzer;

/**
 * Main Swing desktop window for PhishGuard.
 * Handles user interaction and delegates analysis and history logic to services.
 */
public class MainFrame extends JFrame {

    private static final Color HEADER_BG = new Color(15, 23, 42);
    private static final Color ACCENT_BLUE = new Color(2, 132, 199);
    private static final Color ACCENT_CYAN = new Color(56, 189, 248);
    private static final Color PAGE_BG = new Color(241, 245, 249);
    private static final Color CARD_BG = Color.WHITE;
    private static final Color CARD_BORDER = new Color(203, 213, 225);
    private static final Color TEXT_PRIMARY = new Color(15, 23, 42);
    private static final Color TEXT_SECONDARY = new Color(71, 85, 105);
    private static final Color BUTTON_NEUTRAL = new Color(226, 232, 240);
    private static final Color BUTTON_DANGER = new Color(254, 226, 226);
    private static final Color DANGER_TEXT = new Color(185, 28, 28);

    private final UrlAnalyzer urlAnalyzer;
    private final HistoryManager historyManager;

    private JTextField urlField;
    private JLabel scoreValueLabel;
    private JLabel verdictLabel;
    private RiskBarPanel riskBarPanel;
    private JTextArea reasonsArea;
    private JLabel statsLabel;
    private DefaultTableModel tableModel;
    private JTable historyTable;

    public MainFrame() {
        this.urlAnalyzer = new UrlAnalyzer();
        this.historyManager = new HistoryManager();

        initializeWindow();
        buildLayout();
        registerListeners();
        resetAnalysisDisplay();
        updateStatsLabel();
    }

    private void initializeWindow() {
        setTitle("PhishGuard - Phishing URL Analyzer");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setMinimumSize(new Dimension(880, 680));
        setPreferredSize(new Dimension(960, 740));
        setLocationRelativeTo(null);
    }

    private void buildLayout() {
        JPanel rootPanel = new JPanel(new BorderLayout());
        rootPanel.setBackground(PAGE_BG);

        rootPanel.add(createHeaderPanel(), BorderLayout.NORTH);

        JPanel contentPanel = new JPanel();
        contentPanel.setLayout(new BoxLayout(contentPanel, BoxLayout.Y_AXIS));
        contentPanel.setBackground(PAGE_BG);
        contentPanel.setBorder(new EmptyBorder(16, 20, 20, 20));

        contentPanel.add(createInputCard());
        contentPanel.add(Box.createVerticalStrut(14));
        contentPanel.add(createAnalysisCard());
        contentPanel.add(Box.createVerticalStrut(14));
        contentPanel.add(createHistoryCard());

        rootPanel.add(contentPanel, BorderLayout.CENTER);
        setContentPane(rootPanel);
        pack();
    }

    private JPanel createHeaderPanel() {
        JPanel header = new JPanel(new BorderLayout(0, 6));
        header.setBackground(HEADER_BG);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 3, 0, ACCENT_CYAN),
                new EmptyBorder(16, 22, 16, 22)
        ));

        JPanel titleRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        titleRow.setOpaque(false);

        JLabel titleLabel = new JLabel("PhishGuard");
        titleLabel.setFont(new Font("SansSerif", Font.BOLD, 24));
        titleLabel.setForeground(Color.WHITE);

        JLabel subtitleLabel = new JLabel("  |  Phishing URL Analyzer");
        subtitleLabel.setFont(new Font("SansSerif", Font.BOLD, 15));
        subtitleLabel.setForeground(ACCENT_CYAN);

        titleRow.add(titleLabel);
        titleRow.add(subtitleLabel);

        JLabel descriptionLabel = new JLabel(
                "Offline rule-based URL analyzer that detects phishing indicators without connecting to websites.");
        descriptionLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));
        descriptionLabel.setForeground(new Color(203, 213, 225));

        header.add(titleRow, BorderLayout.NORTH);
        header.add(descriptionLabel, BorderLayout.SOUTH);
        return header;
    }

    private JPanel createInputCard() {
        JPanel card = createCardPanel(new BorderLayout(10, 8));
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 105));

        JLabel promptLabel = new JLabel("Enter or Paste URL to Analyze (Live Preview Enabled)");
        promptLabel.setFont(new Font("SansSerif", Font.BOLD, 13));
        promptLabel.setForeground(TEXT_PRIMARY);
        card.add(promptLabel, BorderLayout.NORTH);

        JPanel inputRow = new JPanel(new BorderLayout(10, 0));
        inputRow.setOpaque(false);

        urlField = new JTextField();
        urlField.setFont(new Font("Monospaced", Font.PLAIN, 13));
        urlField.setToolTipText("Example: https://www.google.com or http://192.168.1.1/login/verify");
        urlField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(CARD_BORDER, 1),
                new EmptyBorder(8, 10, 8, 10)
        ));

        JPanel buttonGroup = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttonGroup.setOpaque(false);

        JButton analyzeButton = createStyledButton("Analyze", ACCENT_BLUE, Color.WHITE);
        analyzeButton.addActionListener(e -> analyzeCurrentUrl());

        JButton clearInputButton = createStyledButton("Clear", BUTTON_NEUTRAL, TEXT_PRIMARY);
        clearInputButton.addActionListener(e -> clearInputAndPreview());

        buttonGroup.add(analyzeButton);
        buttonGroup.add(clearInputButton);

        inputRow.add(urlField, BorderLayout.CENTER);
        inputRow.add(buttonGroup, BorderLayout.EAST);

        card.add(inputRow, BorderLayout.CENTER);
        return card;
    }

    private JPanel createAnalysisCard() {
        JPanel card = createCardPanel(new GridBagLayout());
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 240));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;

        // Top summary row: section title + score + verdict badge
        JPanel summaryRow = new JPanel(new BorderLayout());
        summaryRow.setOpaque(false);

        JLabel sectionTitle = new JLabel("Risk Analysis");
        sectionTitle.setFont(new Font("SansSerif", Font.BOLD, 14));
        sectionTitle.setForeground(TEXT_PRIMARY);

        JPanel metricsPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 14, 0));
        metricsPanel.setOpaque(false);

        scoreValueLabel = new JLabel("Score: -- / 100");
        scoreValueLabel.setFont(new Font("SansSerif", Font.BOLD, 14));
        scoreValueLabel.setForeground(TEXT_PRIMARY);

        verdictLabel = new JLabel("WAITING");
        verdictLabel.setFont(new Font("SansSerif", Font.BOLD, 13));
        verdictLabel.setForeground(TEXT_SECONDARY);

        metricsPanel.add(scoreValueLabel);
        metricsPanel.add(verdictLabel);

        summaryRow.add(sectionTitle, BorderLayout.WEST);
        summaryRow.add(metricsPanel, BorderLayout.EAST);

        gbc.gridx = 0;
        gbc.gridy = 0;
        card.add(summaryRow, gbc);

        // Visual risk bar
        riskBarPanel = new RiskBarPanel();
        gbc.gridy = 1;
        card.add(riskBarPanel, gbc);

        // Suspicious reasons text area
        reasonsArea = new JTextArea(4, 40);
        reasonsArea.setEditable(false);
        reasonsArea.setLineWrap(true);
        reasonsArea.setWrapStyleWord(true);
        reasonsArea.setFont(new Font("SansSerif", Font.PLAIN, 12));
        reasonsArea.setBackground(new Color(248, 250, 252));
        reasonsArea.setForeground(TEXT_PRIMARY);
        reasonsArea.setBorder(new EmptyBorder(8, 10, 8, 10));

        JScrollPane reasonsScroll = new JScrollPane(reasonsArea);
        reasonsScroll.setBorder(BorderFactory.createLineBorder(CARD_BORDER, 1));
        gbc.gridy = 2;
        gbc.fill = GridBagConstraints.BOTH;
        gbc.weighty = 1.0;
        card.add(reasonsScroll, gbc);

        // Safety disclaimer
        JLabel disclaimerLabel = new JLabel(
                "Disclaimer: Analysis inspects URL text only and never visits the site. "
                        + "A low score does not guarantee a website is safe.");
        disclaimerLabel.setFont(new Font("SansSerif", Font.ITALIC, 11));
        disclaimerLabel.setForeground(TEXT_SECONDARY);

        gbc.gridy = 3;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weighty = 0.0;
        card.add(disclaimerLabel, gbc);

        return card;
    }

    private JPanel createHistoryCard() {
        JPanel card = createCardPanel(new BorderLayout(0, 10));

        JPanel topToolbar = new JPanel(new BorderLayout(10, 0));
        topToolbar.setOpaque(false);

        JPanel titleAndStats = new JPanel(new BorderLayout(0, 2));
        titleAndStats.setOpaque(false);

        JLabel historyTitle = new JLabel("Scan History");
        historyTitle.setFont(new Font("SansSerif", Font.BOLD, 14));
        historyTitle.setForeground(TEXT_PRIMARY);

        statsLabel = new JLabel();
        statsLabel.setFont(new Font("SansSerif", Font.PLAIN, 12));
        statsLabel.setForeground(TEXT_SECONDARY);

        titleAndStats.add(historyTitle, BorderLayout.NORTH);
        titleAndStats.add(statsLabel, BorderLayout.SOUTH);

        JPanel actionButtons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        actionButtons.setOpaque(false);

        JButton bulkScanButton = createStyledButton("Bulk Scan File", ACCENT_BLUE, Color.WHITE);
        bulkScanButton.addActionListener(e -> performBulkScan());

        JButton exportCsvButton = createStyledButton("Save History CSV", BUTTON_NEUTRAL, TEXT_PRIMARY);
        exportCsvButton.addActionListener(e -> exportHistoryToCsv());

        JButton clearHistoryButton = createStyledButton("Clear History", BUTTON_DANGER, DANGER_TEXT);
        clearHistoryButton.addActionListener(e -> clearHistory());

        actionButtons.add(bulkScanButton);
        actionButtons.add(exportCsvButton);
        actionButtons.add(clearHistoryButton);

        topToolbar.add(titleAndStats, BorderLayout.CENTER);
        topToolbar.add(actionButtons, BorderLayout.EAST);

        String[] columns = {"URL", "Risk Score", "Verdict", "Scan Time"};
        tableModel = new DefaultTableModel(columns, 0) {
            @Override
            public boolean isCellEditable(int row, int column) {
                // Prevent users from editing scan results directly in the table
                return false;
            }
        };

        historyTable = new JTable(tableModel);
        historyTable.setRowHeight(26);
        historyTable.setFont(new Font("SansSerif", Font.PLAIN, 12));
        historyTable.getTableHeader().setFont(new Font("SansSerif", Font.BOLD, 12));
        historyTable.setSelectionBackground(new Color(224, 242, 254));
        historyTable.setSelectionForeground(TEXT_PRIMARY);
        historyTable.setGridColor(new Color(226, 232, 240));

        historyTable.getColumnModel().getColumn(0).setPreferredWidth(380);
        historyTable.getColumnModel().getColumn(1).setPreferredWidth(90);
        historyTable.getColumnModel().getColumn(2).setPreferredWidth(100);
        historyTable.getColumnModel().getColumn(3).setPreferredWidth(160);

        DefaultTableCellRenderer centerRenderer = new DefaultTableCellRenderer();
        centerRenderer.setHorizontalAlignment(SwingConstants.CENTER);
        historyTable.getColumnModel().getColumn(1).setCellRenderer(centerRenderer);
        historyTable.getColumnModel().getColumn(2).setCellRenderer(new VerdictCellRenderer());

        JScrollPane tableScroll = new JScrollPane(historyTable);
        tableScroll.setBorder(BorderFactory.createLineBorder(CARD_BORDER, 1));
        tableScroll.setPreferredSize(new Dimension(800, 210));

        card.add(topToolbar, BorderLayout.NORTH);
        card.add(tableScroll, BorderLayout.CENTER);
        return card;
    }

    private void registerListeners() {
        // Pressing Enter inside the URL text field triggers the same scan as clicking Analyze
        urlField.addActionListener(e -> analyzeCurrentUrl());

        // DocumentListener provides instant live preview without adding entries to history
        urlField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                updateLivePreview();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                updateLivePreview();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                updateLivePreview();
            }
        });
    }

    private void updateLivePreview() {
        String input = urlField.getText();
        if (input == null || input.trim().isEmpty()) {
            resetAnalysisDisplay();
            return;
        }

        try {
            ScanResult preview = urlAnalyzer.analyze(input);
            displayScanResult(preview);
        } catch (InvalidUrlException ex) {
            displayValidationMessage(ex.getMessage());
        }
    }

    private void analyzeCurrentUrl() {
        String input = urlField.getText();
        try {
            ScanResult result = urlAnalyzer.analyze(input);
            displayScanResult(result);
            historyManager.addResult(result);
            refreshHistoryTable(historyManager.getHistory());
            updateStatsLabel();
        } catch (InvalidUrlException ex) {
            displayValidationMessage(ex.getMessage());
            JOptionPane.showMessageDialog(
                    this,
                    ex.getMessage(),
                    "Invalid URL",
                    JOptionPane.WARNING_MESSAGE
            );
        }
    }

    private void clearInputAndPreview() {
        urlField.setText("");
        resetAnalysisDisplay();
        urlField.requestFocusInWindow();
    }

    private void performBulkScan() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Select Text File Containing URLs");
        chooser.setFileFilter(new FileNameExtensionFilter("Text Files (*.txt)", "txt"));

        int choice = chooser.showOpenDialog(this);
        if (choice != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File selectedFile = chooser.getSelectedFile();
        try {
            List<String> lines = historyManager.readUrlsFromFile(selectedFile);
            if (lines.isEmpty()) {
                JOptionPane.showMessageDialog(
                        this,
                        "The selected file does not contain any URLs.",
                        "Empty File",
                        JOptionPane.INFORMATION_MESSAGE
                );
                return;
            }

            List<ScanResult> validResults = urlAnalyzer.analyze(lines);
            int scannedCount = validResults.size();
            int skippedCount = lines.size() - scannedCount;

            historyManager.addResults(validResults);
            // Display bulk scan results ranked from highest risk to lowest risk
            refreshHistoryTable(historyManager.getSortedByRisk());
            updateStatsLabel();

            if (!validResults.isEmpty()) {
                displayScanResult(validResults.get(0));
            }

            String summary = "Bulk scan complete.\n"
                    + "URLs scanned successfully: " + scannedCount + "\n"
                    + "Invalid URLs skipped: " + skippedCount;
            JOptionPane.showMessageDialog(
                    this,
                    summary,
                    "Bulk Scan Summary",
                    JOptionPane.INFORMATION_MESSAGE
            );
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Could not read the selected file:\n" + ex.getMessage(),
                    "File Read Error",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    private void exportHistoryToCsv() {
        if (historyManager.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    "Scan history is empty. Analyze at least one URL before exporting.",
                    "Nothing to Export",
                    JOptionPane.INFORMATION_MESSAGE
            );
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save Scan History as CSV");
        chooser.setSelectedFile(new File("phishguard-history.csv"));
        chooser.setFileFilter(new FileNameExtensionFilter("CSV Files (*.csv)", "csv"));

        int choice = chooser.showSaveDialog(this);
        if (choice != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File targetFile = ensureCsvExtension(chooser.getSelectedFile());
        try {
            historyManager.exportToCsv(targetFile);
            JOptionPane.showMessageDialog(
                    this,
                    "Scan history exported successfully to:\n" + targetFile.getAbsolutePath(),
                    "CSV Export Complete",
                    JOptionPane.INFORMATION_MESSAGE
            );
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "Failed to save CSV file:\n" + ex.getMessage(),
                    "Export Error",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    private void clearHistory() {
        if (historyManager.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    "Scan history is already empty.",
                    "Scan History",
                    JOptionPane.INFORMATION_MESSAGE
            );
            return;
        }

        historyManager.clearHistory();
        refreshHistoryTable(historyManager.getHistory());
        updateStatsLabel();
    }

    private void displayScanResult(ScanResult result) {
        RiskLevel level = result.getRiskLevel();
        Color riskColor = RiskBarPanel.getColorForRisk(level);

        scoreValueLabel.setText("Score: " + result.getRiskScore() + " / 100");
        verdictLabel.setText(level.getDisplayName().toUpperCase() + " RISK");
        verdictLabel.setForeground(riskColor);
        riskBarPanel.setRisk(result.getRiskScore(), level);

        if (result.getReasons().isEmpty()) {
            reasonsArea.setForeground(new Color(22, 163, 74));
            reasonsArea.setText("No suspicious patterns found.");
        } else {
            reasonsArea.setForeground(TEXT_PRIMARY);
            StringBuilder builder = new StringBuilder();
            for (String reason : result.getReasons()) {
                builder.append("• ").append(reason).append("\n");
            }
            reasonsArea.setText(builder.toString().trim());
        }
        reasonsArea.setCaretPosition(0);
    }

    private void displayValidationMessage(String message) {
        scoreValueLabel.setText("Score: -- / 100");
        verdictLabel.setText("INVALID INPUT");
        verdictLabel.setForeground(new Color(180, 83, 9));
        riskBarPanel.reset();

        reasonsArea.setForeground(new Color(180, 83, 9));
        reasonsArea.setText(message);
    }

    private void resetAnalysisDisplay() {
        scoreValueLabel.setText("Score: -- / 100");
        verdictLabel.setText("WAITING");
        verdictLabel.setForeground(TEXT_SECONDARY);
        riskBarPanel.reset();

        reasonsArea.setForeground(TEXT_SECONDARY);
        reasonsArea.setText("Enter an http:// or https:// URL above to view detected risk indicators.");
    }

    private void refreshHistoryTable(List<ScanResult> results) {
        tableModel.setRowCount(0);
        for (ScanResult result : results) {
            tableModel.addRow(new Object[]{
                    result.getUrl(),
                    result.getRiskScore(),
                    result.getRiskLevel(),
                    result.getFormattedScanTime()
            });
        }
    }

    private void updateStatsLabel() {
        Map<RiskLevel, Long> counts = historyManager.getRiskLevelCounts();
        long low = counts.getOrDefault(RiskLevel.LOW, 0L);
        long medium = counts.getOrDefault(RiskLevel.MEDIUM, 0L);
        long high = counts.getOrDefault(RiskLevel.HIGH, 0L);
        long total = low + medium + high;

        statsLabel.setText("Total: " + total
                + "  |  Low: " + low
                + "  |  Medium: " + medium
                + "  |  High: " + high);
    }

    private File ensureCsvExtension(File file) {
        if (file.getName().toLowerCase().endsWith(".csv")) {
            return file;
        }
        return new File(file.getParentFile(), file.getName() + ".csv");
    }

    private JPanel createCardPanel(java.awt.LayoutManager layout) {
        JPanel card = new JPanel(layout);
        card.setBackground(CARD_BG);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(CARD_BORDER, 1),
                new EmptyBorder(12, 14, 12, 14)
        ));
        return card;
    }

    private JButton createStyledButton(String text, Color bgColor, Color fgColor) {
        JButton button = new JButton(text);
        button.setFont(new Font("SansSerif", Font.BOLD, 12));
        button.setBackground(bgColor);
        button.setForeground(fgColor);
        button.setFocusPainted(false);
        button.setOpaque(true);
        button.setBorderPainted(false);
        button.setBorder(new EmptyBorder(8, 14, 8, 14));
        return button;
    }

    /**
     * Renders the Verdict column with Green, Orange, or Red color coding.
     */
    private static class VerdictCellRenderer extends DefaultTableCellRenderer {

        VerdictCellRenderer() {
            setHorizontalAlignment(SwingConstants.CENTER);
        }

        @Override
        public Component getTableCellRendererComponent(
                JTable table,
                Object value,
                boolean isSelected,
                boolean hasFocus,
                int row,
                int column) {
            Component cell = super.getTableCellRendererComponent(
                    table, value, isSelected, hasFocus, row, column);
            setFont(getFont().deriveFont(Font.BOLD));
            if (value instanceof RiskLevel) {
                setForeground(RiskBarPanel.getColorForRisk((RiskLevel) value));
            }
            return cell;
        }
    }
}
