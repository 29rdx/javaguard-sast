package com.javaguard.sast;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Detects OS command execution sinks (Runtime.exec, ProcessBuilder) using
 * dynamic string concatenation or shell wrappers (CWE-78 / OWASP A03:2021).
 */
public class CommandInjectionRule implements SecurityRule {

    private static final Pattern EXEC_CONCAT = Pattern.compile(
        "(Runtime\\.getRuntime\\(\\)\\.exec|new\\s+ProcessBuilder)\\s*\\([^;)]*\\+"
    );
    private static final Pattern SHELL_WRAPPER = Pattern.compile(
        "(\"/bin/sh\"|\"/bin/bash\"|\"cmd\\.exe\"|\"cmd\")\\s*,\\s*(\"-c\"|\"/c\")"
    );

    @Override
    public String ruleId() {
        return "JG-CMD-008";
    }

    @Override
    public List<SecurityFinding> scan(String fileName, String sourceCode) {
        List<SecurityFinding> findings = new ArrayList<>();
        if (sourceCode == null || sourceCode.isBlank()) {
            return findings;
        }
        String[] lines = sourceCode.split("\\R");
        for (int i = 0; i < lines.length; i++) {
            String trimmed = lines[i].trim();
            if (trimmed.startsWith("//") || trimmed.startsWith("*")) {
                continue;
            }
            Matcher concatMatcher = EXEC_CONCAT.matcher(lines[i]);
            Matcher shellMatcher = SHELL_WRAPPER.matcher(lines[i]);
            if (concatMatcher.find() || shellMatcher.find()) {
                findings.add(new SecurityFinding(
                    ruleId(),
                    "CRITICAL",
                    fileName,
                    i + 1,
                    "OS command execution with dynamic concatenation or shell interpreter (CWE-78 Command Injection risk).",
                    trimmed
                ));
            }
        }
        return findings;
    }
}
