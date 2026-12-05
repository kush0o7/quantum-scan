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

# Hidden setup: a clean prompt, and the report goes to a temp folder
Hide
Type "export PS1='$ ' && clear" Enter
Show

# The install is faked: a pre-typed line and a short pause (no real install in the demo)
Type "pipx install quantum-scan"
Sleep 400ms
Enter
Sleep 900ms
Type "  installed package quantum-scan 0.1.0, installed using Python 3.12"
Sleep 1s
Enter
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
