# AuthGuard Report Completion Notes

## Updated files

- `reports/AuthGuard_PartA_Final_Report.docx` — revised for the Verified Data integrity fix, latest test counts, isolated browser results, and Figures 4.13–4.15.
- `docs/report_assets/screenshots/security-reports.jpg` — genuine authenticated Security Reports page from the isolated app.
- `docs/report_assets/screenshots/simulation-verified-data.jpg` — genuine saved simulation Verified Data panel from the isolated app.
- `docs/report_assets/screenshots/ollama-conversation.jpg` — genuine AuthGuard conversation with a real local Ollama answer and its non-authoritative label.

## Verification evidence

- Focused AI assistant tests: 31 passed (18.631 seconds).
- Full suite: 92 passed (45.092 seconds).
- Browser run used synthetic account `qa_verified_1219` and temporary SQLite database under the task-specific temporary directory. The Password Attack simulation was saved as report #2. Its stored facts matched the server-generated Verified Data panel: Brute Force classification, defense enabled, 8 attempts, 2 failed, 5 blocked, 1 successful, 1 rate-limit event, 1 lockout event, and 3413.3 ms elapsed.
- A real local Ollama answer was received in ordinary Assistant mode and labeled “AI explanation · Not authoritative.” Clear Chat removed the conversation.
- In saved-simulation context, an educational qualitative password question was withheld by the factual gate. The Verified Data remained visible and separate. This is a live over-withholding limitation; no leaked claim was displayed.
- The application used the process-level database override. The original `.env` was not edited; its SHA-256 remained `58C142762B4D2D8D787151DCF293F024577B00036ED4EFB04AD22B86CF7ACC20`.
- The temporary application was stopped. Its database remains separate from the project database.

## Report export status

The DOCX has new figures and updated narrative. The existing PDF has **not** been regenerated, and Word fields / static List of Figures page numbers have not been refreshed after the new figures. Word field refresh was interrupted by the user's physical Escape input. The existing PDF therefore remains an older version and should not be treated as matching the updated DOCX.

The existing supervisor names remain unchanged: cover says `DR. Ibrahim elhasoni`, while Acknowledgment says `Muostafa Mohamed Salem`. The author should confirm the correct name before submission.
