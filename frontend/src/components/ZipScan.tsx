import React, { useEffect, useRef, useState } from "react";
import { FileArchive, Upload } from "lucide-react";
import { API_BASE } from "../lib/api";
import { formatBytes } from "./Badges";

interface Props {
  disabled: boolean;
  options: Record<string, unknown>;
  busy: (state: boolean) => void;
  started: (id: string) => void;
}

export function ZipScan({ disabled, options, busy, started }: Props) {
  const [file, choose] = useState<File>();
  const [progress, update] = useState<number>();
  const [error, alert] = useState("");
  const [over, highlight] = useState(false);
  const request = useRef<XMLHttpRequest | null>(null);
  const picker = useRef<HTMLInputElement>(null);
  useEffect(() => () => { request.current?.abort(); }, []);
  function accept(files: FileList | null) {
    if (disabled || request.current) return;
    const item = files?.[0];
    if (!item || files?.length !== 1 || !/\.zip$/i.test(item.name) ||
        !item.size || item.size > 50 * 1024 * 1024) {
      choose(undefined);
      alert("Choose one non-empty ZIP file up to 50 MiB.");
      return;
    }
    alert("");
    choose(item);
  }
  function send() {
    if (!file || disabled || request.current) return;
    const uploadId = Array.from(crypto.getRandomValues(new Uint8Array(16)),
      n => n.toString(16).padStart(2, "0")).join("");
    const xhr = new XMLHttpRequest();
    request.current = xhr;
    busy(true);
    update(0);
    alert("");
    const finish = (message: string) => {
      request.current = null;
      busy(false);
      update(undefined);
      alert(message);
    };
    xhr.open("POST", API_BASE + "/api/scans/zip");
    xhr.timeout = 135000;
    xhr.responseType = "json";
    xhr.setRequestHeader("X-Upload-ID", uploadId);
    xhr.setRequestHeader("Content-Type", "application/zip");
    xhr.setRequestHeader("X-Scan-Options", JSON.stringify(options));
    xhr.upload.onprogress = e => {
      if (e.lengthComputable) update(Math.floor(100 * e.loaded / e.total));
    };
    xhr.onload = () => {
      if (xhr.status === 202 && xhr.response?.id) {
        finish("");
        choose(undefined);
        started(xhr.response.id);
      } else {
        finish(typeof xhr.response?.detail === "string" ? xhr.response.detail :
          "ZIP submission failed (" + xhr.status + "). Check your session and archive size.");
      }
    };
    xhr.onabort = async () => {
      // The API can commit just as the browser aborts the response.
      for (const delay of [0, 250, 750, 1500]) {
        await new Promise(resolve => setTimeout(resolve, delay));
        try {
          const result = await fetch(API_BASE + "/api/scans/zip/" + uploadId + "/cancel",
            {method: "POST", keepalive: true, signal: AbortSignal.timeout(4000)});
          if (result.ok && (await result.json()).status === "cancelled") {
            finish("Upload cancelled. The accepted scan was cancelled.");
            return;
          }
          if (result.status !== 404) break;
        } catch { break; }
      }
      finish("Transfer stopped. Scan cancellation unconfirmed. Check recent scans.");
    };
    xhr.ontimeout = xhr.onerror = () => finish("Upload interrupted. Check recent scans before retrying.");
    xhr.send(file);
  }
  return (
    <section className="panel p-6 space-y-4" aria-label="ZIP upload">
      <h2 className="flex items-center gap-2 text-sm font-semibold"><FileArchive size={18}/> ZIP archive</h2>
      <input ref={picker} type="file" accept=".zip,application/zip" className="hidden"
        aria-label="ZIP file" disabled={disabled} onChange={e=>{accept(e.target.files);e.target.value="";}}/>
      <button type="button" disabled={disabled}
        className={"w-full p-4 rounded-lg border border-dashed text-sm break-all " +
          (over ? "border-indigo-400" : "border-slate-600")}
        onClick={()=>picker.current?.click()}
        onDragOver={e=>{e.preventDefault(); highlight(!disabled);}}
        onDragLeave={()=>highlight(false)}
        onDrop={e=>{e.preventDefault();highlight(false);accept(e.dataTransfer.files);}}>
        {file ? file.name + " · " + formatBytes(file.size) : "Drop a ZIP here or choose a file"}
      </button>
      <p className="text-xs text-slate-400">Up to 50 MiB compressed. Uses the scan options above. Repository scripts are never run.</p>
      {error && <p role="alert" className="text-sm text-amber-300">{error}</p>}
      {progress === undefined ?
        <button type="button" className="btn-secondary" disabled={disabled || !file} onClick={send}><Upload size={15}/> Scan ZIP</button> :
        <div className="space-y-2">
          <progress aria-label="Upload progress" className="w-full" value={progress} max={100}/>
          <p role="status">{progress === 100 ? "Validating upload…" : "Uploading " + progress + "%"}</p>
          <button className="btn-secondary" type="button" onClick={()=>request.current?.abort()}>Cancel upload</button>
        </div>}
    </section>
  );
}
