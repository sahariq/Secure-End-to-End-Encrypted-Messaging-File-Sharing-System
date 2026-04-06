# GitHub Pages Site

This directory contains a static project site intended for GitHub Pages publishing.

## Publish from GitHub

1. Open repository settings in GitHub.
2. Go to Pages.
3. Set source to deploy from a branch.
4. Choose your default branch and /docs folder.
5. Save.

GitHub will publish docs/index.html automatically.

## Local Preview

From repository root:

```bash
python -m http.server 8080
```

Then open:

- http://localhost:8080/docs/
