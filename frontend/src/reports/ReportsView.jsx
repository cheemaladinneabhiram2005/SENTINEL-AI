import { useEffect, useState } from "react";
import { apiRequest, getToken } from "../api";
import { DataTable } from "../components/UI";

export function ReportsView() {
  const [reports, setReports] = useState([]);
  const [title, setTitle] = useState("Executive Security Posture Report");
  const [format, setFormat] = useState("markdown");

  async function load() {
    setReports(await apiRequest("/api/v1/reports"));
  }

  useEffect(() => {
    load();
  }, []);

  async function generate(e) {
    e.preventDefault();
    await apiRequest("/api/v1/reports", {
      method: "POST",
      body: JSON.stringify({ title, report_type: "executive_summary", format }),
    });
    await load();
  }

  async function download(id, filePath) {
    const res = await fetch(`/api/v1/reports/${id}/download`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filePath.split("/").pop();
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="content">
      <div className="card">
        <h2 style={{ margin: "0 0 10px" }}>Security Reports</h2>
        <form className="row" onSubmit={generate}>
          <input value={title} onChange={(e) => setTitle(e.target.value)} style={{ minWidth: 280 }} />
          <select value={format} onChange={(e) => setFormat(e.target.value)}>
            <option value="markdown">Markdown (.md)</option>
            <option value="json">JSON (.json)</option>
          </select>
          <button className="primary" type="submit">Generate Report</button>
        </form>
      </div>

      <div className="card">
        <DataTable
          rows={reports}
          columns={[
            { key: "title", label: "Title" },
            { key: "format", label: "Format" },
            { key: "file_path", label: "Artifact Path" },
            { key: "created_by", label: "Author" },
            {
              key: "dl",
              label: "Download",
              render: (r) => <button className="secondary" onClick={() => download(r.id, r.file_path)}>Download</button>,
            },
          ]}
        />
      </div>
    </div>
  );
}
