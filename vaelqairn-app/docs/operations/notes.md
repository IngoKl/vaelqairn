# Notes

The project notebook holds your hypotheses, observations and follow-up questions. Link a note to the evidence behind it: if result #12 quotes an outdated opening time, attach the note to that result, so a reviewer can open the exchange directly. This page also covers the project search.

## Writing Notes

* **New Note** writes a project-wide note. **Add Note** on a run, result or finding links the note to that item. In chat, use the notebook icon under a reply.
* A run's **Summary** shows the notes on the run and its results. Results and findings show their own.
* Write in Markdown; **Preview** checks the formatting. A blank **Title** takes the first line. **Ctrl + Enter** saves.
* **Pinned** keeps a note at the top; **In Report** puts it into the project report.
* A project's free-text notes from an older version become a pinned note titled **Project Notes**.

The list on the left searches titles, texts and link names (every word must match). It filters to **All Notes**, **Pinned**, **In Report** or **About a Run, Result or Finding**, in a project with several targets also to one target, and sorts by **Recently Updated**, **Recently Created**, **Oldest First** or **Title**, pinned notes first. Pinning or ticking In Report doesn't change a note's "updated" time.

## What Happens to the Links

Moving a run to another project takes along the notes about it, its results and its findings. Moving a finding takes its notes. Deleting a linked item keeps the note, with the link marked **(Deleted)**. Deleting a project removes its notes.

## In the Report and the Export

Tick **In Report** on each note to include (also on the **Report** page). The **Notes** section follows the report's summary and stands before the findings: pinned notes first, then oldest first, each with its title, linked item and last update. HTML reports show headings, lists, tables, quotes, code, bold and italic; links, images and raw HTML stay plain text, so a report never opens or loads anything. Markdown reports keep the formatting and neutralize images, raw HTML and links with a scheme other than `http`, `https` or `mailto`.

**Report + All Data (ZIP)** contains every note, in the report or not, as `notes.json`.

## Searching a Project

**Search** at the top of the sidebar (**Ctrl + K**, **Cmd + K** on a Mac) opens a palette. It goes to any page and searches the current project: run names, notes and ids, results' inputs, outputs and annotations, findings, notes and knowledge entries, with the target each comes from. It lists the newest eight matches of each kind; a page's own search finds the rest.

## Watch Out For

* **Notes can quote model output.** That may be a secret or harmful text. The report escapes it, but check what you mark **In Report** before you hand the report over.
