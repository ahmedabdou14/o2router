// Client-side redraw of a live CostBars figure. Mirrors the markup CostBars.astro renders.
import { TRACK_UNITS, workloadCaption, type CostChart } from '../data/gateways';

const SVG = 'http://www.w3.org/2000/svg';

const el = (tag: string, cls: string, text?: string) => {
  const node = document.createElement(tag);
  node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
};

export function renderCostBars(root: HTMLElement, chart: CostChart, includeOps: boolean): void {
  const note = root.querySelector<HTMLElement>('[data-cost-note]');
  const workload = root.querySelector<HTMLElement>('[data-cost-workload]');
  const list = root.querySelector<HTMLOListElement>('[data-bars]');
  if (note) note.textContent = includeOps ? chart.noteOps : chart.noteFee;
  if (workload) workload.textContent = workloadCaption(chart.inputs);
  if (!list) return;
  list.replaceChildren(
    ...chart.bars.map((b) => {
      const shown = b.id === 'software' || includeOps;
      const li = el('li', 'bar-row is-o2router');
      const svg = document.createElementNS(SVG, 'svg');
      svg.setAttribute('class', 'bar-track');
      svg.setAttribute('viewBox', `0 0 ${TRACK_UNITS} 12`);
      svg.setAttribute('preserveAspectRatio', 'none');
      svg.setAttribute('aria-hidden', 'true');
      if (shown && b.units !== null) {
        const rect = document.createElementNS(SVG, 'rect');
        rect.setAttribute('class', b.id === 'ops' ? 'bar-ops' : 'bar-fill');
        for (const [k, v] of [['x', 0], ['y', 0], ['width', b.units], ['height', 12]] as const) rect.setAttribute(k, String(v));
        svg.append(rect);
      }
      li.append(el('span', 'bar-name', b.name), svg, el('span', 'bar-value', shown ? b.value : 'Not counted'));
      return li;
    }),
  );
}
