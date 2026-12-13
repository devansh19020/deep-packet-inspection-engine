const integer = new Intl.NumberFormat('en-US');

export const formatCount = (n: number) => integer.format(n);

export function formatBytes(n: number): string {
  if (n < 1024) return `${integer.format(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10 * 1024 ? 1 : 0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** A duration or offset in seconds, at a precision that suits its size. */
export function formatSeconds(s: number): string {
  const abs = Math.abs(s);
  if (abs === 0) return '0 s';
  if (abs < 1) return `${+(s * 1000).toFixed(abs < 0.01 ? 2 : 0)} ms`;
  if (abs < 60) return `${+s.toFixed(abs < 10 ? 2 : 1)} s`;
  const minutes = Math.floor(abs / 60);
  const seconds = Math.round(abs % 60);
  return `${s < 0 ? '-' : ''}${minutes} min ${seconds} s`;
}

/** Packet timestamp column: seconds since the first packet, fixed to ms. */
export const formatOffset = (s: number) => s.toFixed(3);

export function plural(n: number, one: string, many = `${one}s`) {
  return `${formatCount(n)} ${n === 1 ? one : many}`;
}
