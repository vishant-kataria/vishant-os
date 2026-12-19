fetch('/api/contacts').then(r => r.json()).then(({support}) => {
  if (/^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(support)) document.getElementById('support').href = 'mailto:' + support;
}).catch(() => { /* The static support link works offline. */ });
