package com.javaguard.sast;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CommandInjectionRuleTest {

    private final CommandInjectionRule rule = new CommandInjectionRule();

    @Test
    void detectsRuntimeExecConcatenation() {
        String code = """
            public class Runner {
                void run(String host) throws Exception {
                    Runtime.getRuntime().exec("ping -c 1 " + host);
                }
            }
            """;
        List<SecurityFinding> findings = rule.scan("Runner.java", code);
        assertEquals(1, findings.size());
        assertEquals("JG-CMD-008", findings.get(0).ruleId());
        assertEquals("CRITICAL", findings.get(0).severity());
    }

    @Test
    void detectsShellInterpreterWrapper() {
        String code = """
            public class ShellExec {
                ProcessBuilder build(String cmd) {
                    return new ProcessBuilder("/bin/sh", "-c", cmd);
                }
            }
            """;
        List<SecurityFinding> findings = rule.scan("ShellExec.java", code);
        assertEquals(1, findings.size());
        assertEquals("JG-CMD-008", findings.get(0).ruleId());
    }

    @Test
    void ignoresStaticArgListWithoutShell() {
        String code = """
            public class SafeExec {
                ProcessBuilder build() {
                    return new ProcessBuilder("ls", "-la");
                }
            }
            """;
        assertTrue(rule.scan("SafeExec.java", code).isEmpty());
    }
}
