package com.termux.shared.shell.command;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.termux.terminal.TerminalSession;

// ZApp replacement for upstream ExecutionCommand (upstream file NOT copied:
// it pulls Markwon, Guava, ResultData/ResultConfig, AppShell and IntentUtils,
// none of which ZApps ships). Minimal data holder with the same package,
// class, Runner/ShellCreateMode enums and field names the copied env classes
// and TerminalService use. No markdown/log/result machinery.
public class ExecutionCommand {

    public enum Runner {
        TERMINAL_SESSION("terminal-session"),
        APP_SHELL("app-shell");

        private final String name;
        Runner(String name) { this.name = name; }
        public String getName() { return name; }

        @Nullable
        public static Runner runnerOf(String name) {
            if (name == null) return null;
            for (Runner runner : values()) {
                if (runner.name.equalsIgnoreCase(name)) return runner;
            }
            return null;
        }

        @NonNull
        public static Runner runnerOf(@Nullable String name, @NonNull Runner def) {
            Runner runner = runnerOf(name);
            return runner != null ? runner : def;
        }
    }

    public enum ShellCreateMode {
        ALWAYS("always"),
        NO_SHELL_WITH_NAME("no-shell-with-name");

        private final String mode;
        ShellCreateMode(String mode) { this.mode = mode; }
        public String getName() { return mode; }

        @Nullable
        public static ShellCreateMode modeOf(String mode) {
            if (mode == null) return null;
            for (ShellCreateMode m : values()) {
                if (m.mode.equalsIgnoreCase(mode)) return m;
            }
            return null;
        }
    }

    public Integer id;
    public int mPid = -1;
    public String executable;
    public String[] arguments;
    public String stdin;
    public String workingDirectory;
    public String runner;
    public boolean isFailsafe;
    public String shellName;
    public String commandLabel;
    public String sessionAction;
    public int backgroundCustomLogLevel;
    public boolean setShellCommandShellEnvironment = true;
    public TerminalSession terminalSession;

    public ExecutionCommand(Integer id, String executable, String[] arguments, String stdin,
                            String workingDirectory, String runner, boolean isFailsafe) {
        this.id = id;
        this.executable = executable;
        this.arguments = arguments;
        this.stdin = stdin;
        this.workingDirectory = workingDirectory;
        this.runner = runner;
        this.isFailsafe = isFailsafe;
    }
}
