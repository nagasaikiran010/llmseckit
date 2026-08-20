# LLMSecKit — Live Demo Page

This folder hosts a **static sample report** for GitHub Pages.

It is a real example of the HTML output produced by LLMSecKit after scanning a
(deliberately vulnerable) test target — showing 16 findings across the four
OWASP LLM Top 10 modules.

## To enable the live demo

1. Go to your repo **Settings → Pages**
2. Under "Build and deployment" → Source: **Deploy from a branch**
3. Branch: **main**, Folder: **/docs**
4. Save

Your demo will be live at:
`https://nagasaikiran010.github.io/llmseckit/`

## Important

This is a **static report only** — the actual scanner is a Python tool that runs
locally (see the main [README](../README.md)). A live, runnable scanner is
intentionally *not* hosted, since a public "scan any URL" tool could be abused
as an attack proxy.
