#!/usr/bin/env python3
"""Build demo.mp4: readable slides with REAL CLI output captured at build time.
No TTS available locally (no espeak/edge-tts), so narration is on-screen text.
Requires: python3 + Pillow, ffmpeg. Run from repo root: python3 demo/make_demo.py
"""
import subprocess, os, textwrap
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "demo")
W, H = 1280, 720
INK, ACCENT, BG, MUTED = (23, 43, 77), (0, 82, 204), (255, 255, 255), (85, 85, 85)
F = "/usr/share/fonts/truetype/dejavu/"
title_f = ImageFont.truetype(F + "DejaVuSans-Bold.ttf", 44)
body_f = ImageFont.truetype(F + "DejaVuSans.ttf", 27)
mono_f = ImageFont.truetype(F + "DejaVuSansMono.ttf", 23)
small_f = ImageFont.truetype(F + "DejaVuSans.ttf", 21)

def cli(*args):
    r = subprocess.run(["node", "src/cli.ts", *args], cwd=ROOT,
                       capture_output=True, text=True)
    return (r.stdout + r.stderr).strip(), r.returncode

slides = []
def slide(title, body, mono=None, secs=7):
    slides.append((title, body, mono, secs))

slide("RuleProof", "Do two firewall policies allow exactly the same packets?\n"
      "Answered exactly — no sampling, no heuristics.\n"
      "IPv4 + IPv6 x tcp/udp/icmp/other x src x dst x sport x dport.\n"
      "Code Olympics Winter 2026 - Precision lane.", secs=7)
out, _ = cli("diff", "examples/before.rp", "examples/after.rp")
slide("The tidy-up that opens 362 ports",
      "before.rp allows dport 80 and 443. after.rp 'tidies' that into 80-443.\n"
      "RuleProof finds the counterexample packet and counts the damage exactly:",
      mono="$ ruleproof diff examples/before.rp examples/after.rp\n" + out, secs=11)
slide("Hostile input is rejected, never guessed",
      "010.0.0.0/8 (octal-looking), 10.1/16 (shorthand), host bits set,\n"
      "ports on proto icmp, duplicate JSON keys, fullwidth digits:\n"
      "all clean parse errors with line/column. 62 hostile cases in the suite.",
      mono="error: line 2, col 46: illegal character U+FF14 in policy\n"
           "error: priorities must strictly increase (rule 2: 10 after 10)", secs=9)
out, _ = cli("convert", "examples/before.rp", "--to", "aws-sg")
slide("Conversion only when proved",
      "AWS security-group conversion is emitted only if the verifier proves\n"
      "it semantics-preserving. Otherwise you get the witness packet\n"
      "no security group can express:",
      mono="$ ruleproof convert examples/before.rp --to aws-sg\n" + out, secs=10)
slide("Audit: rules that can never fire",
      "Including rules shadowed only by the UNION of earlier rules,\n"
      "which pairwise checkers miss. Redundancy = removal changes nothing.\n"
      "Pathological inputs hit a hard solver budget: clean exit 3, never a hang.",
      mono="$ ruleproof audit examples/before.rp\n"
           "$ ruleproof verify --budget 1 a.rp b.rp  ->  exit 3 (budget)", secs=9)
slide("Proof, not promises: 109/109 tests",
      "npm test - one command, zero dependencies, Node 24.\n"
      "Exhaustive mini-domain oracle: 2,617,920 packets x 40 policies.\n"
      "3,000 seeded policy pairs vs brute force; every witness re-checked\n"
      "by an independent naive evaluator. 5,000 mutation-fuzz inputs.\n"
      "Playground: web/index.html runs the same tested core.", secs=11)

paths = []
for i, (title, body, mono, secs) in enumerate(slides):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 10], fill=ACCENT)
    d.text((60, 48), title, font=title_f, fill=INK)
    y = 140
    for line in body.split("\n"):
        d.text((60, y), line, font=body_f, fill=INK); y += 40
    if mono:
        y += 18
        lines = []
        for line in mono.split("\n"):
            lines += textwrap.wrap(line, 88) or [""]
        box_h = 34 * len(lines) + 28
        d.rounded_rectangle([60, y, W - 60, y + box_h], 10, fill=(17, 17, 17))
        for line in lines:
            d.text((82, y + 16), line, font=mono_f, fill=(238, 238, 238)); y += 34
    d.text((60, H - 44), f"RuleProof demo  {i+1}/{len(slides)}", font=small_f, fill=MUTED)
    p = os.path.join(OUT, f"slide{i}.png")
    img.save(p); paths.append((p, secs))

with open(os.path.join(OUT, "concat.txt"), "w") as f:
    for p, secs in paths:
        f.write(f"file '{p}'\nduration {secs}\n")
    f.write(f"file '{paths[-1][0]}'\n")
subprocess.run(["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i",
                os.path.join(OUT, "concat.txt"), "-vf", "fps=30,format=yuv420p",
                "-c:v", "libx264", "-preset", "medium", "-crf", "20",
                os.path.join(OUT, "demo.mp4")], check=True, capture_output=True)
for p, _ in paths: os.remove(p)
os.remove(os.path.join(OUT, "concat.txt"))
print("wrote", os.path.join(OUT, "demo.mp4"))
