// Noid brand: the wordmark (lowercase "noid" with a green "o") and the symbol,
// a green ring taken from that "o". The ring is the agent's avatar and the app icon.

export function wordmark(className = 'wordmark') {
  return `<span class="${className}" role="img" aria-label="Noid">n<span class="wordmark-o">o</span>id</span>`;
}

export function ring(className = 'brand-ring', label = '') {
  const a11y = label ? `role="img" aria-label="${label}"` : 'aria-hidden="true"';
  return `<svg class="${className}" viewBox="0 0 24 24" ${a11y}><circle cx="12" cy="12" r="7.8" fill="none" stroke="currentColor" stroke-width="3.6"/></svg>`;
}
