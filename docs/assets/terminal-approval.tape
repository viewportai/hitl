# The terminal approval prompt, from a real run of examples/python/quickstart: one approve, then one deny with a
# reason. Regenerate with scripts/capture-terminal-approval.sh (it sets a neutral HOME, USER and prompt).
Output docs/assets/terminal-approval.gif

Set Shell "bash"
Set FontSize 15
Set Width 1000
Set Height 640
Set Padding 16
Set TypingSpeed 35ms
Set Theme "Builtin Solarized Dark"

Hide
Type "export PS1='$ ' && clear" Enter
Sleep 300ms
Show

Type "uv run -q --project python python examples/python/quickstart/main.py" Sleep 400ms Enter
Sleep 2.5s
Type "a" Sleep 600ms Enter
Sleep 800ms
Enter
Sleep 2.5s

Type "clear" Enter
Sleep 300ms
Type "uv run -q --project python python examples/python/quickstart/main.py" Sleep 400ms Enter
Sleep 2.5s
Type "d" Sleep 600ms Enter
Sleep 800ms
Type "Order A-1002 was already refunded" Sleep 500ms Enter
Sleep 3s
