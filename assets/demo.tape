# Charm VHS tape for SchemaFirst 10-second CLI demo
# Run with: vhs assets/demo.tape

Output assets/demo.gif

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 14
Set Width 980
Set Height 640
Set Padding 20
Set Theme "GitHub Dark"
Set TypingSpeed 40ms

Type "schemafirst seed-demo --out /tmp/demo_council.db && schemafirst audit --db sqlite:////tmp/demo_council.db --out-dir ./audit_out"
Enter
Sleep 4s

Type "ls ./audit_out/generated_dbt/"
Enter
Sleep 3s
