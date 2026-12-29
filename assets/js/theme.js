(() => {
  'use strict';

  const index = document.querySelector('[data-post-index]');
  if (index) {
    const buttons = [...index.querySelectorAll('button[data-category]')];
    const posts = [...index.querySelectorAll('[data-post]')].map(element => ({
      element,
      categories: element.dataset.category.split(' ')
    }));
    let category = 'all';
    const filter = () => {
      let count = 0;
      posts.forEach(post => {
        const visible = category === 'all' || post.categories.includes(category);
        post.element.hidden = !visible;
        if (visible) count++;
      });
      buttons.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.category === category)));
      index.querySelector('[data-empty-results]').hidden = count !== 0;
      index.querySelector('[data-result-count]').textContent = count === posts.length ? `${count} entries` : `${count} of ${posts.length} entries`;
    };
    index.querySelector('[data-filter-controls]').hidden = false;
    buttons.forEach(button => button.addEventListener('click', () => {
      category = button.dataset.category;
      filter();
    }));
    index.querySelector('[data-reset-filters]').addEventListener('click', () => {
      category = 'all';
      filter();
      index.querySelector('button[data-category="all"]').focus();
    });
    document.querySelectorAll('[data-archive-year]').forEach(link => link.addEventListener('click', () => {
      category = 'all';
      filter();
    }));
  }

  document.querySelectorAll('.prose div.highlighter-rouge').forEach(block => {
    const code = block.querySelector('pre code');
    if (!code) return;
    const language = [...block.classList].find(name => name.startsWith('language-'));
    const toolbar = document.createElement('div');
    toolbar.className = 'code-toolbar';
    const label = document.createElement('span');
    label.textContent = language ? language.replace('language-', '').replace('plaintext', 'text') : 'code';
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'copy-code';
    button.textContent = 'Copy';
    button.setAttribute('aria-label', 'Copy code to clipboard');
    button.setAttribute('aria-live', 'polite');
    let reset;
    button.addEventListener('click', async () => {
      clearTimeout(reset);
      try {
        await navigator.clipboard.writeText(code.textContent);
        button.textContent = 'Copied';
      } catch {
        const selection = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(code);
        selection.removeAllRanges();
        selection.addRange(range);
        button.textContent = 'Code selected';
      }
      reset = setTimeout(() => { button.textContent = 'Copy'; }, 2000);
    });
    toolbar.append(label, button);
    block.prepend(toolbar);
  });

  const article = document.querySelector('[data-article-content]');
  const toc = document.querySelector('[data-toc]');
  if (!article || !toc) return;
  const headings = [...article.querySelectorAll('h2[id], h3[id]')];
  const links = new Map();
  headings.forEach(heading => {
    const title = heading.textContent;
    const anchor = document.createElement('a');
    anchor.className = 'heading-anchor';
    anchor.href = `#${encodeURIComponent(heading.id)}`;
    anchor.textContent = '#';
    anchor.setAttribute('aria-label', `Link to ${title}`);
    heading.prepend(anchor);

    const item = document.createElement('li');
    if (heading.tagName === 'H3') item.className = 'toc-subheading';
    const link = document.createElement('a');
    link.href = anchor.href;
    link.textContent = title;
    item.append(link);
    toc.querySelector('[data-toc-list]').append(item);
    links.set(heading, link);
  });
  if (headings.length > 1) {
    toc.hidden = false;
    article.closest('.article-grid').classList.add('has-toc');
    if ('IntersectionObserver' in window) {
      const observer = new IntersectionObserver(entries => {
        const visible = entries.filter(entry => entry.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (!visible.length) return;
        links.forEach(link => link.removeAttribute('aria-current'));
        links.get(visible[0].target).setAttribute('aria-current', 'location');
      }, { rootMargin: '-5% 0px -65% 0px' });
      headings.forEach(heading => observer.observe(heading));
    }
  }
})();
