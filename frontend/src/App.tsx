import { useCallback, useEffect, useRef, useState, type DragEvent } from 'react';
import {
  ApiError,
  MAX_UPLOAD_BYTES,
  analyzeSample,
  analyzeUpload,
  checkHealth,
  listSamples,
  sampleFileUrl,
} from './api';
import type { AnalysisReport, Sample } from './types';
import { formatBytes } from './format';
import { PacketDissection } from './components/PacketDissection';
import { Results } from './components/Results';

const REPO_URL = 'https://github.com/devansh19020/deep-packet-inspection-engine';

type ServerState = 'checking' | 'waking' | 'ready' | 'unavailable';

/** Polls the health endpoint until the (possibly sleeping) server answers. */
function useServerState(): ServerState {
  const [state, setState] = useState<ServerState>('checking');

  useEffect(() => {
    const controller = new AbortController();
    const deadline = Date.now() + 150_000;
    const slow = setTimeout(() => setState((s) => (s === 'checking' ? 'waking' : s)), 1500);

    (async () => {
      while (!controller.signal.aborted) {
        if (await checkHealth(controller.signal)) {
          setState('ready');
          return;
        }
        if (Date.now() > deadline) {
          setState('unavailable');
          return;
        }
        setState('waking');
        await new Promise((r) => setTimeout(r, 3000));
      }
    })();

    return () => {
      controller.abort();
      clearTimeout(slow);
    };
  }, []);

  return state;
}

type Run =
  | { status: 'idle' }
  | { status: 'loading'; label: string }
  | { status: 'done'; report: AnalysisReport }
  | { status: 'error'; label: string; message: string };

export default function App() {
  const server = useServerState();
  const [samples, setSamples] = useState<Sample[] | null>(null);
  const [samplesError, setSamplesError] = useState<string | null>(null);
  const [run, setRun] = useState<Run>({ status: 'idle' });
  const resultsRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (server !== 'ready') return;
    listSamples()
      .then(setSamples)
      .catch((e: unknown) => setSamplesError(e instanceof ApiError ? e.message : 'Could not load the samples.'));
  }, [server]);

  const analyze = useCallback(async (label: string, job: () => Promise<AnalysisReport>) => {
    setRun({ status: 'loading', label });
    try {
      const report = await job();
      setRun({ status: 'done', report });
      requestAnimationFrame(() => {
        resultsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        resultsRef.current?.focus({ preventScroll: true });
      });
    } catch (e) {
      setRun({
        status: 'error',
        label,
        message: e instanceof ApiError ? e.message : 'Something went wrong while analyzing the capture.',
      });
    }
  }, []);

  // A link like /?sample=suspicious-activity opens straight into that analysis.
  const autoRan = useRef(false);
  useEffect(() => {
    if (!samples || autoRan.current) return;
    autoRan.current = true;
    const id = new URLSearchParams(window.location.search).get('sample');
    const sample = samples.find((s) => s.id === id);
    if (sample) analyze(sample.title, () => analyzeSample(sample.id));
  }, [samples, analyze]);

  const busy = run.status === 'loading';

  return (
    <>
      <header className="site-header">
        <div className="wrap site-header-inner">
          <span className="site-name">DPI Engine</span>
          <nav>
            <a href="#try">Try it</a>
            <a href="#how">How it works</a>
            <a href={REPO_URL}>Source on GitHub</a>
          </nav>
        </div>
      </header>

      <main>
        <section className="hero wrap">
          <div className="hero-copy">
            <h1>Open a packet capture and read it layer by layer</h1>
            <p className="lede">
              A deep packet inspection engine written in Java. It decodes Ethernet, IPv4, TCP and UDP,
              reassembles TCP streams, reads HTTP, TLS and DNS, and raises alerts when traffic matches
              its security rules.
            </p>
            <p className="lede">
              On the right is one real packet from a sample capture, decoded. Hover a layer to find its bytes.
            </p>
            <a className="button button-primary" href="#try">Analyze a capture</a>
          </div>
          <PacketDissection />
        </section>

        <section id="try" className="try wrap" aria-labelledby="try-title">
          <div className="section-head">
            <h2 id="try-title">Analyze a capture</h2>
            <ServerNotice state={server} />
          </div>

          <div className="try-grid">
            <div>
              <h3 className="column-title">Start with a sample</h3>
              <SampleList
                samples={samples}
                error={samplesError}
                serverReady={server === 'ready'}
                busy={busy}
                onAnalyze={(s) => analyze(s.title, () => analyzeSample(s.id))}
              />
            </div>
            <div>
              <h3 className="column-title">Or upload your own</h3>
              <UploadZone
                busy={busy}
                onFile={(file) => analyze(file.name, () => analyzeUpload(file))}
                onReject={(message, label) => setRun({ status: 'error', label, message })}
              />
            </div>
          </div>

          <div aria-live="polite">
            {run.status === 'loading' && (
              <p className="notice notice-progress">
                Analyzing {run.label}…
                {server !== 'ready' && ' The server is waking up first, which can take up to a minute.'}
              </p>
            )}
            {run.status === 'error' && (
              <p className="notice notice-error" role="alert">
                <strong>Could not analyze {run.label}.</strong> {run.message}
              </p>
            )}
          </div>
        </section>

        {run.status === 'done' && (
          <section ref={resultsRef} tabIndex={-1} className="wrap results-section" aria-label="Analysis results">
            <Results report={run.report} />
          </section>
        )}

        <section id="how" className="how wrap" aria-labelledby="how-title">
          <h2 id="how-title">How it works</h2>
          <p className="section-lede">Every capture goes through the same pipeline, one packet at a time.</p>
          <ol className="pipeline">
            <li>
              <h3>Read records</h3>
              <p>Reads the PCAP global header, works out byte order and timestamp precision, then streams packet records.</p>
            </li>
            <li>
              <h3>Decode headers</h3>
              <p>Parses Ethernet, IPv4 (with options), TCP and UDP, checking every length against the bytes actually captured.</p>
            </li>
            <li>
              <h3>Reassemble streams</h3>
              <p>Orders TCP segments by sequence number, buffers gaps, drops retransmitted bytes and follows each connection to its FIN or RST.</p>
            </li>
            <li>
              <h3>Inspect applications</h3>
              <p>Frames HTTP messages from the rebuilt stream, reads the TLS ClientHello for the server name, and decodes DNS questions.</p>
            </li>
            <li>
              <h3>Match rules</h3>
              <p>Checks domains, destination ports and HTTP paths against the rules file, and groups the alerts by flow.</p>
            </li>
          </ol>
        </section>
      </main>

      <footer className="site-footer">
        <div className="wrap">
          <p>
            Built with Java 21 and Spring Boot, and a React front end. All sample traffic is synthetic and
            uses documentation address ranges. Uploaded files are deleted as soon as the analysis ends.
          </p>
          <p><a href={REPO_URL}>Read the source on GitHub</a></p>
        </div>
      </footer>
    </>
  );
}

function ServerNotice({ state }: { state: ServerState }) {
  if (state === 'ready') return null;
  const text =
    state === 'checking'
      ? 'Connecting to the server…'
      : state === 'waking'
        ? 'Starting the server. It sleeps when nobody is using it, so the first visit can take up to a minute.'
        : 'The server is not responding. Reload the page to try again.';
  return (
    <p className={`server-notice server-${state}`} role="status">
      <span className="server-dot" aria-hidden="true" />
      {text}
    </p>
  );
}

function SampleList({ samples, error, serverReady, busy, onAnalyze }: {
  samples: Sample[] | null;
  error: string | null;
  serverReady: boolean;
  busy: boolean;
  onAnalyze: (sample: Sample) => void;
}) {
  if (error) return <p className="notice notice-error">{error}</p>;
  if (!samples) {
    return <p className="empty">{serverReady ? 'Loading samples…' : 'Samples appear once the server is up.'}</p>;
  }

  return (
    <ul className="sample-list">
      {samples.map((s) => (
        <li key={s.id} className="sample">
          <div className="sample-text">
            <h4>{s.title}</h4>
            <p>{s.description}</p>
            <p className="sample-meta">
              {s.highlights.join(', ')}. {formatBytes(s.sizeBytes)}.{' '}
              <a href={sampleFileUrl(s.id)} download>Download</a>
            </p>
          </div>
          <button type="button" className="button" disabled={busy} onClick={() => onAnalyze(s)}>
            Analyze
          </button>
        </li>
      ))}
    </ul>
  );
}

function UploadZone({ busy, onFile, onReject }: {
  busy: boolean;
  onFile: (file: File) => void;
  onReject: (message: string, label: string) => void;
}) {
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const take = (file: File | undefined) => {
    if (!file || busy) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      onReject(`The file is ${formatBytes(file.size)}; the limit is 10 MB. Trim it in Wireshark (File > Export Specified Packets) and try again.`, file.name);
      return;
    }
    onFile(file);
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    take(e.dataTransfer.files[0]);
  };

  return (
    <div
      className="dropzone"
      data-dragging={dragging || undefined}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={onDrop}
    >
      <p className="dropzone-title">Drop a .pcap file here</p>
      <p>Classic PCAP with Ethernet frames, up to 10 MB. PCAPNG files need to be saved as .pcap first.</p>
      <button type="button" className="button" disabled={busy} onClick={() => inputRef.current?.click()}>
        Choose a file
      </button>
      <input
        ref={inputRef}
        type="file"
        accept=".pcap,.cap,.dmp,application/vnd.tcpdump.pcap"
        hidden
        onChange={(e) => {
          take(e.target.files?.[0]);
          e.target.value = '';
        }}
      />
      <p className="dropzone-privacy">Your file is deleted as soon as the analysis finishes. Nothing is stored.</p>
    </div>
  );
}
