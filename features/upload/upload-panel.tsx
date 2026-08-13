"use client";

import { useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { AlertCircle, Check, FileJson, LoaderCircle, Upload } from "lucide-react";

const stages = [
  ["reading", "Reading package-lock.json"],
  ["parsing", "Parsing installed packages"],
  ["resolving", "Resolving dependency relationships"],
  ["osv", "Checking OSV vulnerabilities"],
  ["writing", "Writing graph to CognoDB"],
  ["report", "Generating report"],
] as const;

type Stage = typeof stages[number][0];
type StreamEvent = { type: "stage"; stage: Stage } | { type: "complete"; scanId: string } | { type: "error"; message: string };

export function UploadPanel() {
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File>();
  const [paste, setPaste] = useState("");
  const [dragging, setDragging] = useState(false);
  const [activeStage, setActiveStage] = useState<Stage>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  function choose(candidate?: File) {
    if (!candidate) return;
    setError("");
    setPaste("");
    setFile(candidate);
  }

  async function submit() {
    if (!file && !paste.trim()) {
      setError("Choose a package-lock.json file or paste its JSON first.");
      return;
    }
    setBusy(true);
    setError("");
    setActiveStage("reading");
    const body = new FormData();
    if (file) body.set("lockfile", file);
    else body.set("lockfileJson", paste);
    try {
      const response = await fetch("/api/scans", { method: "POST", body });
      if (!response.body) throw new Error("The scan did not return a response.");
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffered = "";
      while (true) {
        const { value, done } = await reader.read();
        buffered += decoder.decode(value, { stream: !done });
        const lines = buffered.split("\n");
        buffered = lines.pop() ?? "";
        for (const line of lines) {
          if (!line.trim()) continue;
          const event = JSON.parse(line) as StreamEvent;
          if (event.type === "stage") setActiveStage(event.stage);
          if (event.type === "error") throw new Error(event.message);
          if (event.type === "complete") {
            router.push(`/scan/${encodeURIComponent(event.scanId)}`);
            return;
          }
        }
        if (done) break;
      }
      throw new Error("The scan ended before a report was created.");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "The scan could not be completed.");
      setBusy(false);
      setActiveStage(undefined);
    }
  }

  const activeIndex = activeStage ? stages.findIndex(([stage]) => stage === activeStage) : -1;

  return (
    <section className="upload-card" aria-busy={busy}>
      <div className="upload-heading"><span>New dependency scan</span><small>package-lock v2 or v3 · 10 MiB max</small></div>
      {!busy ? <>
        <button
          className={`dropzone ${dragging ? "dragging" : ""}`}
          type="button"
          onClick={() => input.current?.click()}
          onDragOver={(event) => { event.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(event) => { event.preventDefault(); setDragging(false); choose(event.dataTransfer.files[0]); }}
        >
          <span className="upload-icon"><Upload size={23} /></span>
          <strong>{file ? file.name : "Drop package-lock.json here"}</strong>
          <span>{file ? `${(file.size / 1024).toFixed(1)} KiB selected` : "or click to browse your files"}</span>
        </button>
        <input ref={input} hidden type="file" accept=".json,application/json" onChange={(event) => choose(event.target.files?.[0])} />
        <div className="divider"><span>or paste JSON</span></div>
        <label className="paste-field">
          <span>package-lock JSON</span>
          <textarea value={paste} onChange={(event) => { setPaste(event.target.value); setFile(undefined); }} placeholder={'{\n  "lockfileVersion": 3,\n  "packages": { ... }\n}'} />
        </label>
        {error && <div className="form-error"><AlertCircle size={16} />{error}</div>}
        <button className="primary-button" type="button" onClick={() => void submit()}><FileJson size={17} /> Analyze dependency tree</button>
        <p className="privacy-note">Your lockfile is parsed for dependency metadata. The original file is not stored.</p>
      </> : <div className="processing-panel">
        <LoaderCircle className="spin processing-spinner" size={30} />
        <div><h2>Analyzing your dependency tree</h2><p>Keep this page open while the scan completes.</p></div>
        <ol>{stages.map(([stage, label], index) => <li className={index === activeIndex ? "active" : index < activeIndex ? "done" : ""} key={stage}>{index < activeIndex ? <Check size={15} /> : index === activeIndex ? <LoaderCircle className="spin" size={15} /> : <span />}{label}</li>)}</ol>
      </div>}
    </section>
  );
}
