import type { AnalysisReport, Sample } from './types';

export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

export class ApiError extends Error {}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, init);
  } catch {
    throw new ApiError('Could not reach the server. Check your connection and try again.');
  }

  if (response.ok) {
    return (await response.json()) as T;
  }

  let message: string | undefined;
  try {
    message = ((await response.json()) as { error?: string }).error;
  } catch {
    // Not a JSON error body, e.g. a proxy page while the server starts.
  }

  if (!message) {
    message =
      response.status === 502 || response.status === 503
        ? 'The server is still starting. Try again in a few seconds.'
        : `The request failed with status ${response.status}.`;
  }
  throw new ApiError(message);
}

export async function checkHealth(signal: AbortSignal): Promise<boolean> {
  try {
    const response = await fetch('/api/health', { signal, cache: 'no-store' });
    return response.ok;
  } catch {
    return false;
  }
}

export const listSamples = () => request<Sample[]>('/api/samples');

export const analyzeSample = (id: string) =>
  request<AnalysisReport>(`/api/samples/${encodeURIComponent(id)}/analyze`, { method: 'POST' });

export function analyzeUpload(file: File) {
  const body = new FormData();
  body.append('file', file);
  return request<AnalysisReport>('/api/analyze', { method: 'POST', body });
}

export const sampleFileUrl = (id: string) => `/api/samples/${encodeURIComponent(id)}/file`;
