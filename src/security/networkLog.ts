import type { NetworkEvent } from '../types';

type Listener = (events: NetworkEvent[]) => void;

let events: NetworkEvent[] = [];
const listeners = new Set<Listener>();

export function recordNetworkEvent(event: NetworkEvent): void {
  events = [event, ...events].slice(0, 200);
  for (const listener of listeners) {
    listener(events);
  }
}

export function getNetworkEvents(): NetworkEvent[] {
  return events;
}

export function clearNetworkEvents(): void {
  events = [];
  for (const listener of listeners) {
    listener(events);
  }
}

export function subscribeNetworkEvents(listener: Listener): () => void {
  listeners.add(listener);
  listener(events);
  return () => {
    listeners.delete(listener);
  };
}
