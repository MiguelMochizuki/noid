// Drag and drop for kanban cards. The card lifts with a slight tilt, columns open room
// where it will land and, on release, it settles into the reserved slot. Only columns
// allowed by canDrop accept the card; releasing over a blocked column calls onBlocked.
// Touch keeps scrolling: on touch devices the incident panel is the path to act.
// Adapted from daiku ui/v2/work-drag.js.

const settle = { duration: 300, easing: 'cubic-bezier(.16, .9, .3, 1)' };
const reflow = { duration: 240, easing: 'cubic-bezier(.16, .9, .3, 1)' };
const threshold = 6;
const edge = 72;

const reducedMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

function rects(elements) {
  return new Map(elements.map((element) => [element, element.getBoundingClientRect()]));
}

// FLIP: measure, change the DOM, then animate each card from its old spot to the new one.
export function animateReflow(elements, before) {
  if (reducedMotion()) return;
  for (const element of elements) {
    const previous = before.get(element);
    if (!previous) continue;
    const next = element.getBoundingClientRect();
    const dx = previous.left - next.left;
    const dy = previous.top - next.top;
    if (Math.abs(dx) < 1 && Math.abs(dy) < 1) continue;
    element.animate([{ translate: `${dx}px ${dy}px` }, { translate: '0 0' }], reflow);
  }
}

export function enableCardDrag(board, { canDrop, onDrop, onBlocked, onStateChange }) {
  let pending = null;
  let drag = null;
  let scrollFrame = 0;

  const cards = () => [...board.querySelectorAll('.kb-card[data-draggable]')];
  const columns = () => [...board.querySelectorAll('.kb-column')];

  function columnAt(x, y) {
    return document.elementFromPoint(x, y)?.closest('.kb-column') ?? null;
  }

  function placeIn(column, y) {
    const list = column.querySelector('.kb-cards');
    const siblings = [...list.querySelectorAll('.kb-card')].filter((card) => card !== drag.card);
    const before = siblings.find((card) => {
      const box = card.getBoundingClientRect();
      return y < box.top + box.height / 2;
    }) ?? null;
    return { list, before };
  }

  function movePlaceholder(list, before) {
    if (drag.card.parentElement === list && drag.card.nextElementSibling === before) return;
    const all = cards();
    const previous = rects(all);
    list.insertBefore(drag.card, before);
    for (const column of columns()) {
      column.classList.toggle('is-target', column.contains(drag.card) && column !== drag.origin.column);
    }
    animateReflow(all.filter((card) => card !== drag.card), previous);
  }

  function track(x, y) {
    drag.x = x;
    drag.y = y;
    drag.ghost.style.translate = `${x - drag.offsetX}px ${y - drag.offsetY}px`;
    const column = columnAt(x, y);
    drag.blocked = null;
    if (column && (column === drag.origin.column || column.dataset.drop === 'allowed')) {
      const { list, before } = placeIn(column, y);
      movePlaceholder(list, before);
    } else if (column) {
      // Over a blocked column the reserved slot goes back to the origin.
      drag.blocked = column.dataset.column;
      movePlaceholder(drag.origin.list, drag.origin.before);
    }
    autoScroll();
  }

  function autoScroll() {
    cancelAnimationFrame(scrollFrame);
    if (!drag) return;
    const scroller = board.closest('.kb-scroll') ?? board;
    const box = scroller.getBoundingClientRect();
    const dx = drag.x > box.right - edge ? 14 : drag.x < box.left + edge ? -14 : 0;
    const dy = drag.y > window.innerHeight - edge ? 14 : drag.y < edge ? -14 : 0;
    if (!dx && !dy) return;
    scrollFrame = requestAnimationFrame(() => {
      if (!drag) return;
      const before = [scroller.scrollLeft, window.scrollY];
      if (dx) scroller.scrollLeft += dx;
      if (dy) window.scrollBy(0, dy);
      if (scroller.scrollLeft !== before[0] || window.scrollY !== before[1]) track(drag.x, drag.y);
    });
  }

  function start(event) {
    const { card, x, y } = pending;
    pending = null;
    const box = card.getBoundingClientRect();
    const ghost = card.cloneNode(true);
    ghost.classList.add('kb-ghost');
    ghost.removeAttribute('data-draggable');
    ghost.setAttribute('aria-hidden', 'true');
    ghost.inert = true;
    Object.assign(ghost.style, { width: `${box.width}px`, height: `${box.height}px`, left: '0', top: '0' });
    drag = {
      id: card.dataset.id,
      card,
      ghost,
      offsetX: x - box.left,
      offsetY: y - box.top,
      origin: { column: card.closest('.kb-column'), list: card.parentElement, before: card.nextElementSibling },
      x,
      y,
      blocked: null,
    };
    document.body.append(ghost);
    ghost.style.translate = `${box.left}px ${box.top}px`;
    requestAnimationFrame(() => ghost.classList.add('is-lifted'));
    card.classList.add('is-placeholder');
    board.classList.add('is-dragging');
    for (const column of columns()) {
      if (column === drag.origin.column) continue;
      const reason = canDrop(drag.id, column.dataset.column);
      column.dataset.drop = reason === true ? 'allowed' : 'blocked';
      const hint = column.querySelector('.kb-hint');
      if (hint) hint.textContent = reason === true ? '' : reason;
    }
    document.documentElement.classList.add('kb-grabbing');
    onStateChange?.(true);
    track(event.clientX, event.clientY);
  }

  function finish(cancelled) {
    cancelAnimationFrame(scrollFrame);
    const current = drag;
    drag = null;
    if (cancelled) current.origin.list.insertBefore(current.card, current.origin.before);
    for (const column of columns()) {
      column.classList.remove('is-target');
      delete column.dataset.drop;
    }
    board.classList.remove('is-dragging');
    document.documentElement.classList.remove('kb-grabbing');
    const target = current.card.getBoundingClientRect();
    const column = current.card.closest('.kb-column');
    const land = () => {
      current.ghost.remove();
      current.card.classList.remove('is-placeholder');
      onStateChange?.(false);
      if (cancelled) return;
      if (column !== current.origin.column) onDrop(current.id, column.dataset.column, current.origin.column.dataset.column);
      else if (current.blocked) onBlocked?.(current.id, current.blocked);
    };
    if (reducedMotion()) return land();
    current.ghost.classList.remove('is-lifted');
    current.ghost.animate(
      [{ translate: current.ghost.style.translate }, { translate: `${target.left}px ${target.top}px` }],
      { ...settle, fill: 'forwards' },
    ).finished.then(land, land);
  }

  function onPointerDown(event) {
    if (event.button !== 0 || event.pointerType === 'touch' || drag) return;
    const card = event.target.closest('.kb-card[data-draggable]');
    if (!card || !board.contains(card)) return;
    pending = { card, x: event.clientX, y: event.clientY };
  }

  function onPointerMove(event) {
    if (drag) {
      event.preventDefault();
      track(event.clientX, event.clientY);
      return;
    }
    if (!pending) return;
    if (Math.hypot(event.clientX - pending.x, event.clientY - pending.y) < threshold) return;
    window.getSelection()?.removeAllRanges();
    start(event);
  }

  function onPointerUp() {
    pending = null;
    if (!drag) return;
    // The click that ends a drag must not open the card under the pointer.
    window.addEventListener('click', swallow, { capture: true, once: true });
    setTimeout(() => window.removeEventListener('click', swallow, { capture: true }), 0);
    finish(false);
  }

  function onCancel() {
    pending = null;
    if (drag) finish(true);
  }

  function onKeyDown(event) {
    if (event.key === 'Escape' && drag) {
      event.preventDefault();
      event.stopPropagation();
      finish(true);
    }
  }

  function swallow(event) {
    event.preventDefault();
    event.stopPropagation();
  }

  function onDragStart(event) {
    if (event.target.closest?.('.kb-card[data-draggable]')) event.preventDefault();
  }

  board.addEventListener('pointerdown', onPointerDown);
  board.addEventListener('dragstart', onDragStart);
  window.addEventListener('pointermove', onPointerMove, { passive: false });
  window.addEventListener('pointerup', onPointerUp);
  window.addEventListener('pointercancel', onCancel);
  window.addEventListener('blur', onCancel);
  window.addEventListener('keydown', onKeyDown, true);
  return {
    isDragging: () => Boolean(drag),
    destroy() {
      if (drag) finish(true);
      board.removeEventListener('pointerdown', onPointerDown);
      board.removeEventListener('dragstart', onDragStart);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', onPointerUp);
      window.removeEventListener('pointercancel', onCancel);
      window.removeEventListener('blur', onCancel);
      window.removeEventListener('keydown', onKeyDown, true);
    },
  };
}
