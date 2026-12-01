# PhishGuard – Phishing URL Analyzer

## Project Description

**PhishGuard** is an offline Java Swing desktop application built for a Programming Paradigm assignment. It inspects URL text using seven heuristic phishing detection rules, calculates a risk score from `0` to `100`, classifies the URL as **Low**, **Medium**, or **High** risk, and explains every suspicious indicator found—without ever connecting to the target website.

> **Disclaimer:** PhishGuard performs rule-based text inspection only. A low risk score does not guarantee that a website is safe.

---

## Features

- **Single URL Analysis**: Enter or paste any `http://` or `https://` URL and click **Analyze** (or press **Enter**).
- **Live URL Preview**: Updates the risk score, classification badge, color-coded visual risk bar, and reasons in real time as you type—without modifying scan history.
- **Visual Risk Indicator**: Custom `RiskBarPanel` rendered in **Green** (Low: 0–24), **Orange** (Medium: 25–49), or **Red** (High: 50–100).
- **Scan History Table**: Non-editable `JTable` displaying `URL`, `Risk Score`, color-coded `Verdict`, and `Scan Time`, along with live risk-level summary counts.
- **Bulk URL Scanning**: Load a `.txt` file (such as `sample_urls.txt`), analyze all valid URLs, skip invalid entries safely, rank results from highest to lowest risk, and show a scan/skip summary.
- **CSV Export**: Export all scan history (`url,score,verdict,time,reasons`) to a `.csv` file with proper RFC 4180 quoting/escaping.
- **Clear Controls**: Clear the URL input/preview or clear the entire scan history.

---

## Technology Used

- **Language**: Java (JDK 8+ / tested on JDK 25)
- **GUI**: Java Swing (`JFrame`, `JPanel`, `JTable`, `JFileChooser`, `JOptionPane`, custom `Graphics2D` painting)
- **Data Storage**: Java Collections Framework (`List`, `ArrayList`, `Map`, `Collections`)
- **File Handling**: Java NIO / I/O (`Files`, `BufferedWriter`, `File`)
- **Functional Programming**: Java Lambda Expressions, Stream API, Method References, `Predicate` composition
- **External Dependencies**: None (100% built-in JDK APIs)

---

## Project Structure

```text
PhishGuard/
├── sample_urls.txt
├── README.md
├── src/
│   └── phishguard/
│       ├── Main.java
│       ├── model/
│       │   ├── Scorable.java
│       │   ├── DetectionRule.java
│       │   ├── LengthRule.java
│       │   ├── IpAddressRule.java
│       │   ├── AtSymbolRule.java
│       │   ├── SubdomainRule.java
│       │   ├── HttpsRule.java
│       │   ├── LookalikeRule.java
│       │   ├── SuspiciousWordRule.java
│       │   ├── RiskLevel.java
│       │   └── ScanResult.java
│       ├── service/
│       │   ├── InvalidUrlException.java
│       │   ├── UrlAnalyzer.java
│       │   └── HistoryManager.java
│       ├── util/
│       │   └── UrlUtils.java
│       └── ui/
│           ├── MainFrame.java
│           └── RiskBarPanel.java
└── test/
    └── phishguard/
        └── PhishGuardBackendTest.java
```

---

## How to Open and Run in Apache NetBeans

Because the project uses a clean, IDE-agnostic `src/` folder without generated IDE clutter, you can open it directly in Apache NetBeans:

1. Open **Apache NetBeans**.
2. Go to **File → New Project...**
3. Select **Java with Ant → Java Project with Existing Sources** and click **Next**.
4. Set **Project Name** to `PhishGuard` and choose **Project Folder** (e.g., `D:\pp_assignment\PhishGuard-NetBeans` or `D:\pp_assignment\PhishGuard`), then click **Next**.
5. Under **Source Package Folders**, click **Add Folder...** and select `D:\pp_assignment\PhishGuard\src`.
6. Optionally add `D:\pp_assignment\PhishGuard\test` under **Test Package Folders**, then click **Finish**.
7. Right-click the project → **Properties → Run**, set **Main Class** to `phishguard.Main`, and click **OK**.
8. Click **Run Project** (`F6`).

### Running from Command Line (Windows PowerShell)

```powershell
mkdir out
javac -encoding UTF-8 -d out (Get-ChildItem -Recurse src -Filter *.java | ForEach-Object { $_.FullName })
java -cp out phishguard.Main
```

---

## Detection Rules

Each rule extends `DetectionRule` (which implements `Scorable`), runs independently, and contributes its weight when triggered. The total score is capped at `100`.

| # | Rule Class | Condition | Weight | Reason |
|---|---|---|---:|---|
| 1 | `LengthRule` | URL length > 75 characters | 10 | URL is unusually long. |
| 2 | `IpAddressRule` | Hostname is a valid IPv4 address | 25 | Uses an IP address instead of a domain name. |
| 3 | `AtSymbolRule` | URL contains `@` | 20 | Contains '@', which can hide the real destination. |
| 4 | `SubdomainRule` | Hostname contains > 3 dots | 15 | Too many subdomains. |
| 5 | `HttpsRule` | Scheme is not `https` | 10 | Does not use HTTPS. |
| 6 | `LookalikeRule` | Hostname matches brand typos (`paypa1`, `paypai`, `g00gle`, `gooogle`, `faceb00k`, `amaz0n`, `arnazon`, `micros0ft`, `netfliix`, `app1e`) | 25 | Imitates a well-known brand name. |
| 7 | `SuspiciousWordRule` | URL contains >= 2 sensitive words (`login`, `verify`, `update`, `secure`, `account`, `bank`, `free`, `bonus`, `password`, `confirm`) | 15 | Contains several sensitive words. |

**Risk Classification:**
- `0 – 24`: **Low** (Green)
- `25 – 49`: **Medium** (Orange)
- `50 – 100`: **High** (Red)

---

## Programming Paradigms Demonstrated

### 1. Object-Oriented Programming (OOP)
- **Interfaces & Abstraction**: `Scorable` defines the scoring contract; `DetectionRule` provides shared metadata and `score()` implementation while declaring `abstract boolean check(String url)`.
- **Inheritance & Runtime Polymorphism**: All seven rule classes extend `DetectionRule` and override `check()`, allowing `UrlAnalyzer` to evaluate `List<DetectionRule>` uniformly.
- **Encapsulation & Immutability**: `ScanResult` uses `private final` fields, defensive unmodifiable lists, and getters without setters.
- **Method & Constructor Overloading**: `UrlAnalyzer` overloads `analyze(String)` and `analyze(List<String>)`; `ScanResult` provides overloaded constructors.
- **Enums & Custom Exceptions**: `RiskLevel` encapsulates score thresholds; `InvalidUrlException` communicates URL validation errors cleanly.

### 2. Functional Programming (Java 8+ Streams & Lambdas)
- **`UrlAnalyzer`**: Uses `.stream().filter(...)`, `.mapToInt(...).sum()`, `.map(DetectionRule::getReason)`, and `.sorted(Comparator.comparingInt(ScanResult::getRiskScore).reversed())`.
- **`LookalikeRule` & `SuspiciousWordRule`**: Use `Stream.anyMatch(host::contains)` and `Stream.filter(lowerUrl::contains).count()` with method references.
- **`HistoryManager`**: Uses `Collectors.groupingBy(ScanResult::getRiskLevel, Collectors.counting())` for dashboard statistics, and `Predicate` composition (`nonNull.and(isEmpty.negate())`) with `Files.lines()` when reading URL files.

### 3. Event-Driven Programming (Java Swing)
- **`SwingUtilities.invokeLater()`**: Launches the GUI safely on the Event Dispatch Thread (`Main.java`).
- **`ActionListener`**: Handles button clicks (`Analyze`, `Clear`, `Bulk Scan File`, `Save History CSV`, `Clear History`) and pressing **Enter** in the URL text field.
- **`DocumentListener`**: Reacts to live typing/pasting (`insertUpdate`, `removeUpdate`, `changedUpdate`) to update the preview display without altering scan history.
- **`JFileChooser` & `JOptionPane`**: Interactive file dialogs and error/summary notifications.

---

## Verified Test Cases

| Test | Input | Expected Score | Actual Score | Verdict |
|---|---|---:|---:|---|
| 1 | `https://www.google.com` | 0 | 0 | Low |
| 2 | `http://www.google.com` | 10 | 10 | Low |
| 3 | `http://192.168.1.1/login/verify` | 50 | 50 | High |
| 4 | `http://google.com@evil.com` | 30 | 30 | Medium |
| 5 | `http://paypa1-secure-login.com/verify` | 50 | 50 | High |
| 6 | `https://example.com/` + 80 `'a'` characters | 10 | 10 | Low |
| 7 | `http://a.b.c.d.example.com/update/account` | 40 | 40 | Medium |
