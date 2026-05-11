# docs/assets

Visual assets referenced from the project README.

## hero.gif (generated)

The hero animation embedded at the top of `README.md` / `README_JP.md`. Not checked in directly — generated from [`hero.tape`](hero.tape) so anyone can regenerate it deterministically.

### Regenerate

```bash
# 1. Install vhs + runtime deps (one-time)
go install github.com/charmbracelet/vhs@latest
sudo apt-get install -y ttyd ffmpeg     # Linux
brew install vhs ttyd ffmpeg            # macOS

# 2. From the repo root
vhs docs/assets/hero.tape
# → produces docs/assets/hero.gif (~1-2 MB, 12-18 s)
```

If you want a still frame, vhs writes a final-frame PNG alongside the GIF when `Output` accepts the `.png` extension; or extract one with `ffmpeg -i hero.gif -vf "select=eq(n\,0)" -vframes 1 hero.png`.

### Style notes

- 1100 × 600, 14 pt, "Tomorrow Night" theme — readable on GitHub's mobile and desktop renderers.
- Typing speed 35 ms; pauses tuned so a 12-second skim conveys the full pipeline.
- The demo references `examples/sample_program/` fixture data so it does not require a live target.

### Updating

Edit `hero.tape` and re-run `vhs`. Commit the regenerated `hero.gif` alongside the tape change so reviewers can see the diff. Keep the GIF under ~3 MB; raise `TypingSpeed` (e.g. 25 ms) before adding more frames.
