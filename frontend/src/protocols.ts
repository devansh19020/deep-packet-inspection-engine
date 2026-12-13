// Protocols keep one color everywhere (bars, packet list), in the
// validated categorical order. Anything else is drawn in neutral gray.
// Slot 8 (red) is left out so it never competes with alert red.
const SLOTS: Record<string, number> = {
  TLS: 1,
  HTTP: 2,
  DNS: 3,
  'Other TCP': 4,
  SSH: 5,
  SMTP: 6,
  ARP: 7,
};

export function protocolColor(protocol: string): string {
  const slot = SLOTS[protocol];
  return slot ? `var(--series-${slot})` : 'var(--series-other)';
}
