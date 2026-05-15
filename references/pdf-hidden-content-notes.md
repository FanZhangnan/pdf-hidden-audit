# PDF Hidden Content Notes

PDFs can hold content that is not obvious in a normal viewer. Common places to inspect:

- Metadata: Info dictionary and XMP streams can contain authoring history, software, timestamps, titles, keywords, custom namespaces, and document IDs.
- Incremental updates: saving changes can append a new revision while older object bytes remain in the file. This is important for redaction review.
- Attachments: embedded files can appear through name trees, file specifications, associated files, portfolios, or collection dictionaries.
- Actions: JavaScript, OpenAction, AA additional actions, launch actions, submit-form actions, rich media, movies, 3D, and renditions can run or reveal content in capable viewers.
- Forms: AcroForm and XFA data can include prefilled values, hidden fields, scripts, or widget annotations.
- Annotations: annotations can be invisible, hidden, no-view, print-only, or outside the visible page area.
- Optional content: OCG/OCMD layers can be initially disabled or viewer-dependent.
- Graphics state: text can be rendered with mode `3 Tr`, transparent ExtGState, white fill/stroke colors, clipping paths, masks, or coordinates outside the page box.
- Streams: content may be compressed, encoded, or stored in object streams. A byte scan is useful but not a complete parser.

Recommended confidence levels:

- Metadata or named action tokens in raw objects are strong evidence that the feature exists.
- Invisible rendering operators in decoded page streams are strong hidden-content signals.
- White color, clipping, masks, and extreme coordinates are heuristic signals because they depend on page background, transformations, and viewer behavior.
- No static scan can prove the absence of hidden content in every valid PDF. For sensitive documents, combine low-level audit, full parser checks, rendered page review, and OCR/text comparison.
