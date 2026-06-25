# CyberShield AI

CyberShield AI is an agentic multi-document cybersecurity research, threat investigation and incident response assistant. It lets analysts upload security evidence, preview files, ask evidence-grounded questions, extract indicators of compromise, review workflow steps, build Threat Graphs and generate incident reports.

## Features

- Upload PDF, DOCX, TXT, LOG, Markdown, CSV, JSON and HTML evidence
- Preview uploaded files with the existing full document viewer
- Search current evidence, selected evidence or all ready evidence
- Ask Gemini 2.5 Flash evidence-grounded questions with citations
- Use local evidence search when Gemini is unavailable
- Extract IOCs locally in the browser
- Build session findings, timelines and related-evidence summaries
- Generate a Cytoscape-based Threat Graph
- Export notes, workflow data, graph artifacts and incident reports
- Use Light, Dark, Eye Comfort and System themes
- Store visitor Gemini keys only in browser `sessionStorage`

## Privacy Notice

Files are processed in the browser where possible. The application does not store uploaded files in an external database. Relevant selected evidence may be sent to Gemini when the analyst asks a question. The Gemini key remains in the browser session and is not committed to the project.

Do not upload confidential production evidence to an untrusted public deployment.

## How To Run Locally

Start a local static server from the project folder:

```bash
python -m http.server 5173
```

Then open:

```text
http://127.0.0.1:5173/index.html
```

You can also run the bundled Node static server:

```bash
node local-server.cjs
```

Then open:

```text
http://127.0.0.1:8080/index.html
```

## Gemini API Key

1. Open the app.
2. Click `API Key Required`.
3. Paste a Gemini API key.
4. Save it.

CyberShield AI tests the key before showing `Connected`. The key is stored only for the current browser session.

## Deployment

This project can be deployed as a static site using GitHub Pages, Vercel, Netlify or similar static hosting. The optional `api/gemini.js` route remains compatible with Vercel for server-side Gemini proxy deployments using `GEMINI_API_KEY`.

## Disclaimer

CyberShield AI is a document-based investigation and decision-support tool. It is not a live SIEM, antivirus product or autonomous response platform. AI findings and recommended actions must be verified by a qualified cybersecurity analyst.