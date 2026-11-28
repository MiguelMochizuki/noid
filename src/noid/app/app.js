// Shell: routing between Home, Tasks, Agents and Logs, the side panel, settings and the simulation notice.
import { hydrateIcons } from './icons.js';
import { getConnector, operator } from './api.js';

const views = {
  home: () => import('./home.js'),
  tasks: () => import('./tasks.js'),
  agents: () => import('./agents.js'),
  logs: () => import('./audit-timeline.js'),
};

const view = document.querySelector('#view');
const panel = document.querySelector('#panel');
const panelTitle = document.querySelector('#panel-title');
const panelBody = document.querySelector('#panel-body');
let cleanup = null;
let panelCleanup = null;
let current = null;

export const shell = {
  // Opens the right-hand panel. render(body) may return a cleanup function.
  openPanel(title, render) {
    panelCleanup?.();
    panelTitle.textContent = title;
    panelBody.replaceChildren();
    panel.hidden = false;
    panelCleanup = render(panelBody) || null;
    hydrateIcons(panel);
  },
  setPanelTitle(title) { panelTitle.textContent = title; },
  closePanel() {
    panelCleanup?.();
    panelCleanup = null;
    panel.hidden = true;
  },
  // Opens the incident detail; the module is shared by every view.
  async openIncident(id) {
    const { openIncidentPanel } = await import('./incident.js');
    openIncidentPanel(id, shell);
  },
};

document.querySelector('#panel-close').addEventListener('click', () => shell.closePanel());
addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && !panel.hidden && !document.querySelector('dialog[open]')) shell.closePanel();
});

async function route() {
  const name = location.hash.slice(1).split('/')[0] || 'home';
  const key = views[name] ? name : 'home';
  document.querySelectorAll('[data-nav]').forEach((link) => {
    if (link.dataset.nav === key) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  if (key === current) return;
  current = key;
  cleanup?.();
  cleanup = null;
  view.replaceChildren();
  view.dataset.view = key;
  try {
    const module = await views[key]();
    if (current !== key) return;
    cleanup = (await module.mount(view, shell)) || null;
    hydrateIcons(view);
  } catch (error) {
    const message = document.createElement('div');
    message.className = 'error-box';
    message.textContent = `Não foi possível abrir esta tela. ${error.message}`;
    view.replaceChildren(message);
  }
}

function renderOperator(name) {
  document.querySelector('#account-name').textContent = name;
  const parts = name.split(/[\s._-]+/).filter(Boolean);
  const initials = (parts.length > 1 ? parts[0][0] + parts[1][0] : name.slice(0, 2)).toUpperCase();
  document.querySelector('#account-initials').textContent = initials || 'OP';
}

const settings = document.querySelector('#settings');
const settingsInput = document.querySelector('#settings-operator');
document.querySelector('#settings-open').addEventListener('click', () => {
  settingsInput.value = operator.get();
  settings.showModal();
});
settings.addEventListener('close', () => {
  const name = settingsInput.value.trim();
  if (settings.returnValue === 'save' && name) operator.set(name);
});
operator.onChange(renderOperator);

async function refreshNotice() {
  const banner = document.querySelector('#sim-banner');
  try {
    const state = await getConnector();
    const notice = state.simulated ? state.notice || 'Conector simulado. A contenção não reflete tráfego real.' : '';
    banner.hidden = !state.simulated && !state.containment_paused;
    banner.textContent = [state.containment_paused ? 'Contenção pausada.' : '', notice].filter(Boolean).join(' ');
  } catch {
    banner.hidden = false;
    banner.textContent = 'Não foi possível consultar o estado do conector.';
  }
}

hydrateIcons();
renderOperator(operator.get());
addEventListener('hashchange', route);
route();
refreshNotice();
setInterval(() => { if (!document.hidden) refreshNotice(); }, 15000);
