# Screen-recording the "works inside Claude Code" demo

Goal: a 15–25 second clip of Claude Code scanning a repo with quantum-scan and explaining the
result. Save it as `docs/assets/claude-code-demo.gif` (aim for under 5 MB).

## Before you record (once)

```bash
pipx install "quantum-scan[mcp]"
claude mcp add quantum-scan -- quantum-scan mcp
claude mcp list            # quantum-scan should show as connected
```

Use a throwaway terminal profile: dark theme, font size 18 to 20, window about 110x30, no
personal paths or prompts visible (`export PS1='$ '`).

## Steps to record

1. `git clone https://github.com/kush0o7/quantum-scan && cd quantum-scan/examples/vulnerable-app`
2. Start Claude Code: `claude`
3. Type this prompt exactly:

   ```
   Is this repo quantum-safe? Use quantum-scan.
   ```
4. Approve the `quantum-scan` tool when asked (choose "yes" once).
5. Let Claude answer: it should call `scan`, report the score (41/100, grade D), list the top
   fixes, and name the files. Pause 3 seconds on the answer.
6. Optional second prompt, if time allows: `Explain the top finding and show me the fix.`
   (it calls `explain`).

## Recording

- macOS: QuickTime (File, New Screen Recording) or Cmd+Shift+5, then convert:
  `ffmpeg -i demo.mov -vf "fps=12,scale=1000:-1:flags=lanczos" docs/assets/claude-code-demo.gif`
- Or with [asciinema + agg](https://github.com/asciinema/agg) for a crisp terminal GIF.

## Check before committing

- No personal paths, usernames or tokens visible.
- The tool name `quantum-scan` is visible in the tool-call line.
- File size under 5 MB (`ls -lh docs/assets/claude-code-demo.gif`).
