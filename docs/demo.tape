# Regenerate with:  vhs docs/demo.tape   (run from the repo root; needs quantum-scan on PATH)
Output docs/assets/demo.gif
Output docs/assets/demo.mp4

Set Shell "bash"
Set FontSize 20
Set Width 1200
Set Height 780
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 55ms
Set PlaybackSpeed 1

# Hidden setup: clean prompt, and a stand-in `pipx` (docs/demo-bin/pipx) that prints what a
# real install prints. The demo never installs anything; no error may appear on screen.
Hide
Type "export PS1='$ '"
Enter
Type "export PATH=$PWD/docs/demo-bin:$PATH"
Enter
Type "clear"
Enter
Show

Type "pipx install quantum-scan"
Sleep 400ms
Enter
Sleep 2500ms
Type "clear"
Enter

Type "cd examples/vulnerable-app"
Enter
Sleep 400ms
Hide
Type "clear"
Enter
Show
Type "quantum-scan"
Sleep 400ms
Enter
Sleep 3s
