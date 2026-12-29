# Mcsky's blog

A local Jekyll theme inspired by classic Winamp skins, with a moving EQ, post index, and charcoal, green, and amber colors. Layouts, styles, and scripts live in this repository; there is no theme gem or frontend build step.

```sh
bundle install
bundle exec jekyll serve
```

Open `http://127.0.0.1:4000`. GitHub Pages uses the existing workflow in `.github/workflows/jekyll.yml`.

- `_layouts/` — post index, articles, pages, and shared document.
- `_includes/` — header and the existing analytics and comment integrations.
- `assets/css/theme.css` — colors, window chrome, EQ animation, typography, responsive layouts, and syntax highlighting. Colors and fonts are defined at the top.
- `assets/js/theme.js` — category filtering, code copying, and article contents.
- `assets/js/background.js` — faint trails on the existing dot grid, paused for reduced motion and inactive tabs.
- `_data/display_type.json` — pixel lettering for the display. Each vector grid unit renders at one CSS pixel, matching the social icons; accessible text accompanies each label.

Add posts under `_posts/` with the existing `layout`, `title`, `date`, `categories`, and `description` front matter. Categories, archives, and contents are generated automatically. All posts and navigation remain available without JavaScript.

The EQ animates in CSS and stays still when reduced motion is enabled. Articles include section links and code copying, with responsive layouts and print styles.
