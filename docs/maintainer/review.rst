review: TUI-based patch review workflow (alpha)
================================================

.. warning::

   ``b4 review`` is a **technology preview** (alpha). Commands, keybindings,
   configuration options, and on-disk formats may change in incompatible ways
   between releases. Bug reports and feedback are welcome at tools@kernel.org.

The ``b4 review`` command provides a TUI-based workflow for maintainers
who receive patches on mailing lists. It lets you track incoming patch
series, review diffs with inline commenting, add code-review trailers,
send review emails, and accept (apply) patches — all from a single
terminal interface.

The workflow is built around a lightweight SQLite tracking database that
records every series you are interested in, together with a per-series
review branch in your git repository where comments, trailers, and
review state are persisted between sessions.

Getting started
---------------

Enrolling a repository
~~~~~~~~~~~~~~~~~~~~~~
Before you can track series, you need to enroll the repository::

    b4 review enroll [path] [-i identifier]

This creates metadata under ``.git/b4-review/`` and a SQLite database in
``$XDG_DATA_HOME/b4/review/``. The ``-i`` flag sets the project
identifier (defaults to the repository directory name). You only need to
do this once per repository.

The ``-i`` flag lets you work with multiple checkouts of the same git
repository, for example if you manage multiple subsystems. This way you
can have ``~/work/linux-subsystemA`` with identifier "subsystemA" and
``~/work/linux-subsystemB`` with identifier "subsystemB".

Tracking a series
~~~~~~~~~~~~~~~~~
Once enrolled, add a series to the tracking database::

    b4 review track <msgid|url|change-id> [-i identifier]

You can also pipe a message on stdin::

    cat message.eml | b4 review track

This makes it easy to integrate with mail clients. For example, to
track a series directly from mutt with a single keypress, add the
following to your ``~/.muttrc``::

    macro index 8 "<pipe-message>~/bin/b4 review track -i linux-subsystemA<return>"

Pressing ``8`` on any message in the series will pipe it to b4 and
start tracking.

B4 fetches the series from lore, discovers all available revisions
(older and newer), and stores everything in the tracking database.
Press ``Ctrl-C`` at any point to cancel the network operation; b4
exits cleanly with status 130.

Tracking unthreaded series
^^^^^^^^^^^^^^^^^^^^^^^^^^
When a submitter sends patches without proper threading (each patch as a
separate, unrelated message), you can use ``--rethread`` to stitch them
together. Pass any single patch from the series and b4 auto-discovers
the rest::

    b4 review track --rethread <msgid>

B4 searches lore for other patches from the same author sent within a
1-hour window, matches them by ``[PATCH n/m]`` counters and version,
and assembles the full series. You can also provide all message IDs
explicitly::

    b4 review track --rethread <msgid1> <msgid2> [<msgid3> ...]

Or read them from stdin::

    b4 review track --rethread - < msgids.txt

The ``--rethread`` flag cannot be combined with a positional series
identifier.

If the submitter also posted a correctly threaded re-send of the same
version, b4 prefers that copy instead of stitching. And if the
unthreaded series is a new version of one you already track, it is
recorded as a new revision of that series rather than a duplicate.

.. versionadded:: v0.16

Using the TUI
-------------
Launch the TUI inside the repository with::

    b4 review tui [-i identifier]

If you are already on a review branch (``b4/review/<change-id>``), the
TUI opens the review interface directly and shows a notification
suggesting you switch to your target branch (configured via
:term:`b4.review-target-branch`, or ``master``/``main`` by default)
if you want to see the full tracking list instead. Otherwise it starts
in the tracking list.

You can leave the tui running. Any series added in another terminal will
be automatically recognized and displayed.

Tracking list
~~~~~~~~~~~~~
The tracking list shows all series you are following, with their current
status.

**Series lifecycle**

Every tracked series passes through these statuses:

=============  =========================================================
Status         Meaning
=============  =========================================================
``new``        Freshly tracked, not yet reviewed
``reviewing``  Review branch created, review in progress
``replied``    Review comments sent to the mailing list
``waiting``    Waiting for a new revision from the submitter
``snoozed``    Deferred until a date, duration, or git tag
``partial``    Some patches applied; remainder still under review
``accepted``   All patches applied to the target branch
``thanked``    Thank-you note sent to the contributor
``landed``     Every patch is already in a checked remote (shown, never
               stored; see :ref:`review_landed`)
``archived``   Review completed and archived
``gone``       Review branch deleted or missing (e.g. after a sync)
=============  =========================================================

Series are grouped by lifecycle stage — Active (reviewing/replied/
partial/accepted/thanked), New, Waiting, Snoozed, and Gone — and sorted
within each group by the most recent activity, whether that is a new
mailing list reply or a local status change. A ``waiting`` series is
pulled up into the Active group the moment a newer revision is
discovered: the upgrade it was waiting for is now available, so it
surfaces alongside the other actionable series instead of staying at
the bottom of the list.

**Listing columns**

Each row in the tracking list shows:

* **Submitter** — patch author name (truncated if necessary)
* **A** — attestation indicator: ``✔`` when all signatures verify,
  a red ``!`` when a signing key changed or was rejected (see
  :doc:`kr`), blank otherwise (details shown in the bottom panel)
* **A·R·T** — Acked-by · Reviewed-by · Tested-by trailer counts
  collected from the review branch
* **Msgs** — total message count for the thread, with any unseen
  messages shown as ``+N`` in yellow (populated after pressing ``u``)
* **S** — single-character status symbol, optionally followed by a
  flag: ``*`` means the tracking data needs a refresh, ``↑`` means a
  newer revision is available (upgrade via the action menu). The two
  are mutually exclusive — ``↑`` can only appear once revision data
  has been fetched
* **Subject** — compact ``[subsystem,vN,0/M]`` prefix followed by the
  series subject. Snoozed series show their wake-up date/time or Git tag
  before the subject, for example ``(until tag v6.15-rc3)``. The
  ``0/M`` part is shown in yellow when late patches wait to be added
  to the review branch (see below).

**Status symbols**

=======  =============
Symbol   Status
=======  =============
``★``    new
``✎``    reviewing
``↩``    replied
``↻``    waiting
``⏸``    snoozed
``◐``    partial
``∈``    accepted
``✓``    thanked
``↓``    landed
``∅``    gone
=======  =============

**Keybindings**

============  ===========================================================
Key           Action
============  ===========================================================
``Enter``     Enter series (reviewing) or open action menu (other states)
``r``         Review — create or re-enter the review branch
``t``         Target branch — set or clear the per-series target branch
``c``         CI checks — run configured check commands and show results
              (see :ref:`ci_check_protocol`)
``e``         Thread — open the lite thread viewer (see below)
``a``         Action menu — context-sensitive actions (see below)
``d``         Range-diff between revisions
``u``         Update — fetch latest trailers and check for newer
              revisions for the selected series; press ``Escape`` or
              ``q`` to cancel
``U``         Update all — same as ``u`` but for all tracked series
              (skipping snoozed); press ``Escape`` or ``q`` to cancel
              mid-run — series already updated are saved
``l``         Limit — filter the list of displayed series. Plain text
              matches subjects and submitters; ``s:<status>`` filters
              by status (``s:landed`` included), ``t:<target-branch>``
              by target branch, and
              ``up:`` shows only series with an upgrade available
              (``up:no`` inverts). Multiple tokens combine with AND
``i``         Details — hide or show the details panel at the bottom.
              ``Escape`` also hides it. It stays hidden while you move
              the cursor, which leaves more room for the list
``s``         Shell — suspend to an interactive sub-shell
``p``         Patchwork — switch to the Patchwork browser (if configured)
``T``         Queue — view and deliver queued thank-you messages (visible
              only when the queue is non-empty; see
              :ref:`queuing thanks <thanks_queue>`)
``j``/``k``   Move cursor down/up
``?``         Help — show keybinding reference
``Q``         Quit
============  ===========================================================

Quitting takes a capital ``Q`` in all b4 TUI apps (tracking list,
review interface, Patchwork browser, and ``b4 bugs``). Bare ``q``
only shows a reminder notification, so a stray keypress during
navigation cannot quit the app accidentally. Modal dialogs and
sub-views (thread viewer, message view, help) still close with
``q`` as before.

.. versionchanged:: v0.16
   Previously bare ``q`` quit the app directly.

Press ``t`` to open the target branch dialog. Type a branch name
(recently used branches are suggested) and press ``Enter`` to run an
applicability check — b4 will test-apply the series patches against the
chosen branch and report whether they apply cleanly. Press ``Ctrl-y``
to confirm without checking, ``Ctrl-d`` to clear the per-series target
and fall back to the configured default, or ``Escape`` to cancel
without changes.

Press ``r`` to start a review. Before applying the series to a review
branch, b4 shows a base selection dialog pre-filled with the best base
it can determine: your current ``HEAD`` when the series applies cleanly
there, then the base specified by the series itself (when the commit is
present in your repository), then a guess based on blob matching, and
``HEAD`` as the last resort. If you always want a specific pre-fill
(for example, the current ``HEAD``), set :term:`b4.review-apply-base` —
what b4 would have detected automatically is then shown in the dialog
hint instead. The input remains editable either way, and the chosen
base is validated before the series is applied. The same dialog (and
the same pre-fill logic) is used when upgrading a tracked series to a
newer revision.

The ``a`` key opens a context-sensitive action menu. Each action has a
single-keypress shortcut shown in square brackets so you can act
quickly — for example, ``a`` then ``T`` to take a series. Available
actions depend on the series status:

When a series is signed with a changed or rejected key, the menu
starts with ``[K]`` **Decide about the signing key**: accept the key
as an additional one (``a``), as a replacement (``r``), or reject it
(``x``).

**Reviewing / replied:**

* ``[T]`` **Take** — apply patches to the target branch
* ``[R]`` **Rebase** — rebase review branch onto HEAD
* ``[w]`` **Mark as waiting** — waiting on new revision
* ``[s]`` **Snooze** — defer until a date, duration, or git tag
* ``[U]`` **Upgrade** — switch to a newer revision (when available)
* ``[L]`` **Add late patches** — add patches that reached the archive after the
  review branch was created (when available)
* ``[l]`` **Link a revision** — manually associate a revision by message-id
* ``[A]`` **Abandon** / ``[x]`` **Archive**

**Partial** (some patches applied, remainder still in review):

* ``[T]`` **Take remaining patches** — apply more patches from the series
* ``[R]`` **Rebase** — rebase review branch onto HEAD
* ``[t]`` **Thank** — send a thank-you for the patches already applied
* ``[w]`` **Mark as waiting** — waiting on a new revision
* ``[s]`` **Snooze** — defer until later
* ``[U]`` **Upgrade** — switch to a newer revision (when available)
* ``[L]`` **Add late patches** — add patches that reached the archive after the
  review branch was created (when available)
* ``[A]`` **Abandon** / ``[x]`` **Archive**

**New / gone:**

* ``[r]`` **Review** — create or re-enter the review branch
* ``[U]`` **Upgrade** — switch to a newer revision (new only, when available)
* ``[s]`` **Snooze** — defer until later (new only)
* ``[l]`` **Link a revision** — manually associate a revision by message-id (new only)
* ``[A]`` **Abandon**

**Waiting:**

* ``[U]`` **Upgrade** — switch to the newer revision (when available)
* ``[L]`` **Add late patches** — add patches that reached the archive after the
  review branch was created (when available)
* ``[r]`` **Review** — return to reviewing
* ``[l]`` **Link a revision** — manually associate a revision by message-id
* ``[A]`` **Abandon** / ``[x]`` **Archive**

**Snoozed:**

* ``[u]`` **Unsnooze** — wake up and restore previous status
* ``[A]`` **Abandon** / ``[x]`` **Archive**

**Accepted:**

* ``[t]`` **Thank** — send a thank-you note
* ``[U]`` **Upgrade** — switch to a newer revision (when available)
* ``[r]`` **Return to reviewing** — reopen if accepted prematurely
* ``[A]`` **Abandon** / ``[x]`` **Archive**

**Thanked:**

* ``[U]`` **Upgrade** — switch to a newer revision (when available)
* ``[r]`` **Return to reviewing** — reopen if thanked prematurely

The details panel at the bottom shows the full original subject, sender,
attestation status, send date, status, change-ID, lore link, known
revisions, and the review branch name for active and snoozed series.

**Late patches**

A series tracked while its patches are still reaching the archive (sent
a few minutes apart, or not archived yet) gets a review branch with
only the patches that were there by then. When an update finds that
more of them have arrived, the details panel shows a ``Late`` row and
the ``0/M`` part of the subject turns yellow. Nothing is applied
without you: use ``a`` then ``L`` to add the patches on top of the ones
on the review branch. As with a new review branch, b4 shows suspicious
characters before applying, and opens a shell if a patch needs a
conflict resolved.

Patches that follow the ones on the branch are added on top of them.
When a late patch belongs in the middle (for example, patch 2 of a
branch that has patches 1 and 3), b4 applies all patches again on the
same base, in the right order. Your reviews, notes and follow-up
trailers stay with their patches. Patches taken from the archive again
lose what was done to them on the review branch, such as a reworded
commit message or a conflict resolved when they were first applied. b4
always asks before it goes on, and lists the patches whose changes or
subject differ from what was sent.

A review branch that is checked out must be switched away from first.

**Attestation display**

The attestation row shows the DKIM and patatt signature verification
results for the series. Possible states:

* **pending** — not yet checked; press ``u`` to update
* **no signatures** — checked, but no DKIM or patatt signatures found
* **✔ identity** (green) — signature verified successfully
* **? identity (no key)** (orange) — signed, but the verifying key is
  not available locally
* **✘ identity (signature failed)** (red) — key is available but
  verification failed
* **✔ identity (TOFU: N series)** (green) — signed with a key b4 has
  seen in N other series from this address
* **? identity (TOFU: new key)** (orange) — first series with this
  key; not a pass
* **✘ identity (key changed / rejected key / retired key)** (red) — see
  :doc:`kr`; for a changed or rejected key, decide via ``a`` then ``K``

Attestation is checked automatically when a series is updated (``u`` or
``U``) and when a review branch is checked out. Results are stored in
the tracking database and displayed without re-checking on subsequent
views. Key decisions (``b4 kr accept``/``reject``) show up right away,
without a new check. The attestation check honours the
:term:`b4.attestation-policy`, :term:`b4.attestation-staleness-days` and
:term:`b4.attestation-tofu` configuration options.

Lite thread viewer
~~~~~~~~~~~~~~~~~~
Pressing ``e`` on any series opens a mutt-style thread viewer that
fetches the full mailing list thread from lore and displays it in two
levels:

**Thread index** — a flat list of all messages (patches and follow-ups)
with a flag column, date, author, mutt-style threading tree art, and
subject. Each message has one of four visual states:

- **Unseen** (``N``) — not yet opened in the message viewer. Shown in
  the warning colour.
- **Flagged** (``★``) — marked as important by the maintainer. Shown in
  bold accent colour for the entire row. Toggle with ``F`` in the
  message viewer.
- **Answered** (``↩``) — the maintainer has replied to the parent of
  this message (either from b4 or detected from their own email client).
  Shown with a dim accent.
- **Seen** — previously opened. The row is dimmed.

Flag state is stored in a cross-project ``messages.sqlite3`` database
(under ``$XDG_DATA_HOME/b4/review/``) keyed by message-id, so flags
persist across sessions and work from both the tracking list and the
Patchwork browser. When a review branch is checked out, all patches
in the series are automatically marked as seen. Replies sent by the
maintainer from an external email client are detected when the thread
is loaded, and the parent messages are marked as answered.

Your own messages are also marked as seen automatically, so replying
to a series never lights up its unread badge: replies sent through b4
are recorded at send time, and messages whose ``From:`` exactly
matches your configured identity (``sendemail.from``, falling back to
``user.email``) are marked as seen whenever series updates are
fetched. Mail sent from any other address is deliberately not
auto-marked.

**Message view** — full headers (Date, From, To, Cc, Subject, Link,
Attestation) and message body with diff syntax highlighting and
quoted-line dimming. Addresses are packed horizontally to make good use
of available terminal width.

The thread viewer is available from both the tracking list and the
Patchwork browser, providing a quick way to read a thread and fire off
a reply without creating a review branch.

*Thread index keybindings*

===============  =========================================================
Key              Action
===============  =========================================================
``Enter``        Open the selected message in the message viewer
``j``/``k``      Move cursor down/up
``q``            Close the thread viewer
===============  =========================================================

*Message view keybindings*

================  ========================================================
Key               Action
================  ========================================================
``j``/``k``       Next/previous message in thread
``Enter``         Scroll down one line
``Backspace``     Scroll up one line
``Space``         Page down
``-``             Page up
``S``             Skip past the next block of quoted text
``^``             Jump to top of message
``$``             Jump to bottom of message
``r``             Reply to the current message
``F``             Toggle flagged (important) state
``q``/``Escape``  Return to the thread index
================  ========================================================

The ``S`` key works like mutt's skip-quoted: it scans forward from the
current scroll position, finds the next block of quoted lines (``>``
prefixed), skips past it, and scrolls to the first non-quoted line with
a couple of trailing quote lines visible for context.

Review interface
~~~~~~~~~~~~~~~~
The review interface presents a split-pane view: the left pane lists
patches in the series, and the right pane shows the diff for the
selected patch.

**Review mode keybindings**

=========================  =============================================
Key                        Action
=========================  =============================================
``[``/``]``                Previous/next patch
``j``/``k``                Scroll down/up
``h``/``l``                Scroll left/right
``Space``/``Backspace``    Page down/up
``.``/``,``                Jump to next/previous review comment
``Tab``                    Switch focus between panels
``t``                      Trailers — quickly add Reviewed-by, Acked-by, etc.
``r``                      Reply — open ``$EDITOR`` to reply
``N``                      Notes — view or edit review notes
``f``                      Followups — toggle follow-up messages and external
                           inline comments from lore
``a``                      Agent — run review LLM agent (if configured)
``d``                      Done — toggle "done" state on the current patch
``x``                      Skip — toggle "skip" state on the current patch
``H``                      Hide skipped — toggle visibility of skipped patches
``c``                      CI checks — run check commands and show results
                           (see :ref:`ci_check_protocol`)
``Ctrl-y``                 Send review emails (see :ref:`drafts <review_quick_send>`)
``e``                      Toggle email mode
``s``                      Shell — suspend to an interactive sub-shell
``?``                      Help — show keybinding reference
``Q``                      Quit (bare ``q`` only shows a reminder)
=========================  =============================================

For series without a cover letter, the notes viewer (``N``) and review
summary also show series-level notes alongside the selected patch's notes.
These are labelled ``(series)``. Editing changes your note on the selected
patch; deleting all notes removes all notes shown in the viewer, after
asking for confirmation, because the series notes appear on every patch.

**Email preview mode keybindings**

==========  ============================================================
Key         Action
==========  ============================================================
``T``       Edit To/Cc/Bcc recipients
``R``       Discard the unsent review draft (with confirmation)
``Ctrl-y``  Send review emails (``S`` still works as a legacy alias)
``e``       Toggle email mode
==========  ============================================================

**Inline diff comments**

Press ``r`` on a patch to open ``$EDITOR`` with the quoted commit
message and diff. The content uses the standard mailing-list reply
format: original content is quoted with a ``>`` prefix and your comments go on
unquoted lines between quoted sections.

To leave a comment, write it on a new line below the quoted diff line
you want to comment on::

    > @@ -10,3 +10,4 @@
    >  context line
    > +new_function();

    Needs a NULL check here.

    > +return result;

You can also comment on the commit message — it appears quoted at the
top of the editor, before the diff content. Comments before the first
quoted line are stored as general comments on the patch.

On save, b4 parses your reply and extracts each comment, associating
it with the nearest preceding quoted line (file path and line number,
or commit message line). Any trailers you added (e.g. ``Reviewed-by``)
are extracted and stored separately. Your comments are displayed in the
diff view as coloured bordered panels with your name shown in the
bottom-right corner. Use ``.`` and ``,`` to jump between comments.

Press ``r`` again to re-open the editor with your existing comments
interleaved into the quoted content for further editing.

To throw away a draft you have not sent yet, enter email preview mode with
``e``, select the patch or cover letter, press ``R``, and confirm. Your
unsent reply, inline comments, trailers, and manual review state are
removed, and the next ``r`` starts again from the original quoted content.
B4 keeps what you already sent, your private notes, and feedback from other
reviewers. The patch itself does not change, and sent mail cannot be
recalled.

When you send review emails, b4 automatically builds a standard
quoted-reply for each patch: only hunks that contain comments are
included, diff lines are quoted with ``>``, and your comments appear
unquoted after the relevant line — matching the format expected on
mailing lists. To keep replies concise, b4 shows at most 5 lines of
diff context above each comment and collapses larger gaps with a
``> [...]`` marker.

**Following up after a send**

You can keep reviewing a revision after you sent your review. Add a
comment or a trailer and send again: b4 sends only what is new since
the last send.

* A comment you already sent stays in the diff view. When you press
  ``r``, the editor opens a fresh buffer that shows it with the ``|``
  prefix, marked ``(sent)``. Like comments from other reviewers, these
  lines are not sent.
* A trailer you already sent stays ticked in the trailer menu and is
  not sent again. To take back a ``NACKed-by`` you sent, tick the
  trailer you want instead, and b4 sends that one.

A review sent by an older b4, which did not record what it sent, counts
as sent in full.

The left pane summarises the review state per reviewer using a trailer
overlay. This overlay always shows all reviewers — both your own review
and any external reviewers — so you can see at a glance who has
commented on the current patch.

**Reply templates**

By default, outgoing review replies contain only the quoted content,
your comments, and your signature. To wrap every reply in a standard
greeting and sign-off, point :term:`b4.review-reply-template` at a
template file::

    [b4]
      review-reply-template = ~/.config/b4/review-reply-template

The template must contain the ``${reply}`` placeholder, which expands
to the reply content itself (the quoted patch context, your comments,
and any trailers)::

    Hi ${firstname},

    ${reply}

    Cheers,
    ${myname}

Lines starting with ``#`` are removed, and substitution follows the
same rules as the ``b4 ty`` thank-you templates. The template applies
to both per-patch replies and the cover-letter reply, and the wrapped
result is visible in email mode (``e``) before sending. See
``review-reply-template.example`` shipped with b4 for all supported
placeholders.

**External inline comments**

B4 can display inline comments from external sources alongside your own
in the diff view. These sources include:

* **Follow-up messages** — replies to patches on the mailing list that
  quote diff lines and add comments. These use the standard
  mailing-list review format: diff lines quoted with ``>`` and
  unquoted reviewer comments.
* **Sashiko** — the `sashiko.dev <https://sashiko.dev>`_ AI code review
  service (when :term:`b4.sashiko-url` is configured).
* **Review agents** — AI review agents invoked with ``a``.

External inline comments are only displayed when follow-ups are active
— press ``f`` to toggle them on. Your own comments are always visible
regardless of the ``f`` state. When external comments are hidden, the
diff view shows a ``≡`` gutter marker in the left margin on lines that
have external comments, so you can see at a glance where reviewers have
commented without loading the full panels.

Each reviewer's comments are displayed in a distinct colour (green is
excluded from the palette to avoid blending with diff additions). The
reviewer's full name is shown in the bottom-right corner of each
comment panel; your own comments show "You" instead of your name.

**Adopting external comments**

When you open the reply editor (``r``), external reviewer comments are
shown with a ``|`` prefix::

    > +new_function();

    | Pat Reviewer <pat@example.com>:
    |
    | Is it possible for this code to trigger an exception
    | on heterogeneous systems?
    |
    | via: https://lore.kernel.org/...

    > +return result;

Lines starting with ``|`` are read-only — they are shown in the editor
for context but are not saved as your own comments.

To adopt an external comment as your own (for example, to endorse an
agent suggestion or incorporate a reviewer's point), delete the ``|``
prefix from the comment lines::

    > +new_function();

    Is it possible for this code to trigger an exception
    on heterogeneous systems?

    > +return result;

The comment is now treated as yours and will be included when you send
review emails. You can also edit the text before saving. The original
reviewer's copy remains in the tracking data.

.. _review_editor_plugins:

**Editor syntax highlighting**

B4 ships syntax highlighting files for Vim and Emacs in the ``misc/``
directory. These provide diff-aware colouring for the reply editor
format: quoted additions in green, removals in red, hunk headers in
cyan, external ``|`` comments visually bracketed, and your own comments
in the default foreground. Spell checking is limited to your own
comment lines.

**Trimming quoted context (any editor)**

No editor plugin is required to prune a run of quoted context. Put the
following marker alone on a line after the quoted lines you want to discard::

    >--cut--

When the reply is sent, b4 removes the contiguous run of quoted lines above
the marker, stopping at your last unquoted note, and replaces it with the
same breadcrumb used by the Vim and Emacs trimming commands::

    > [ ... 42 lines skipped ... ]

Quoted context below the marker is left untouched. Only ``>``-quoted lines
contribute to the count, so your own notes are always boundaries and can
never be discarded. If you type the marker while the cursor is still in the
quoted flow, ``> >--cut--`` is accepted as an equivalent spelling.

Hand-typed markers and the Vim/Emacs commands produce identical output and
coalesce with each other. If a plugin-generated breadcrumb is immediately
above ``>--cut--``, its recorded count is absorbed into the new breadcrumb instead
of leaving two markers. This works in both the main review reply editor and
the follow-up quick-reply editor.

*Vim*

Copy or symlink the files into your Vim configuration::

    mkdir -p ~/.vim/syntax ~/.vim/ftdetect ~/.vim/ftplugin
    ln -s /path/to/b4/misc/vim/syntax/b4review.vim ~/.vim/syntax/
    ln -s /path/to/b4/misc/vim/ftdetect/b4review.vim ~/.vim/ftdetect/
    ln -s /path/to/b4/misc/vim/ftplugin/b4review.vim ~/.vim/ftplugin/

The ftplugin disables auto-wrapping and auto-reflow of quoted lines (so
an aggressive ``formatoptions`` cannot silently rewrap or join the diff)
and adds the hunk-trimming mappings described below, so install it
alongside the syntax file. If ftdetect does not work with your plugin
manager, add this to your ``~/.vimrc`` instead::

    augroup filetypedetect
      autocmd BufNewFile,BufRead *.b4-review.eml set filetype=b4review
    augroup END

**Trimming quoted context (Vim)**

When you send a reply, b4 automatically drops the quoted diff left below
your last comment. The Vim ftplugin adds two mappings for pruning the
rest interactively as you read, each leaving a
``[ ... NN lines skipped ... ]`` marker where context was removed
(``<LocalLeader>`` is ``\`` by default):

==================  ====================================================
Key                 Action
==================  ====================================================
``<LocalLeader>h``  Delete the hunk under the cursor
``<LocalLeader>H``  Delete the uncommented hunks above the current one
==================  ====================================================

The same actions are available as the ``:B4DelHunk`` and
``:B4DelHunksBefore`` commands, and as ``<Plug>(B4DeleteHunk)`` /
``<Plug>(B4DeleteHunksBefore)`` if you prefer to bind your own keys.
Press ``u`` to undo. What you leave in the buffer is exactly what gets
sent.

For the lazier variant, ``<LocalLeader>c`` (or ``:B4Cut``, or
``<Plug>(B4AddCut)``) drops a ``>--cut--`` marker on the line below the
cursor, so the line you are sitting on falls inside the discarded run. Nothing
is removed in the buffer; b4 resolves the marker on send, exactly as it does
for one you typed by hand, and leaves the same breadcrumb. Park the cursor at
the bottom of a boring run rather than hunting for hunk boundaries. The marker
is highlighted so it is easy to spot, in both its bare and ``> >--cut--``
spellings. Unlike the mappings above, this one is not affected by
``g:b4review_skipped_marker`` — the marker is b4's own, editor-independent
feature and the mapping only saves you the typing.

By default only the mappings above leave a marker. If you would like the
same breadcrumb whenever you delete quoted lines with ordinary editing
commands — ``dd``, ``5dd``, ``dap``, a visual-mode ``d``, ``:d`` and so
on — opt in from your ``~/.vimrc``::

    let g:b4review_auto_marker = 1

Only the quoted diff (``>``) lines you delete are counted; your own notes
and ``|`` external comments are not, and a delete that removes no quoted
lines leaves no marker. This is off by default because reacting to every
edit can be surprising. Two global variables tune the feature:

``g:b4review_skipped_marker``
    Master switch, ``1`` by default. Set it to ``0`` to disable the whole
    skip-marker feature — the ``<LocalLeader>h`` / ``<LocalLeader>H``
    mappings, their commands and the auto-marker — leaving only the syntax
    highlighting, the ``<LocalLeader>c`` cut marker and the comment adoption
    described below.

``g:b4review_auto_marker``
    ``0`` by default. Set it to ``1`` to also leave a marker when you
    delete quoted lines with ordinary editing commands, not just the
    mappings. Has no effect when the master switch is off, and can be
    overridden per-buffer with ``b:b4review_auto_marker``.

**Adopting reviewer comments (Vim)**

Comments from AI agents and other reviewers are loaded as read-only
``|``-quoted blocks, which b4 drops when it sends. To make one your own,
put the cursor anywhere in the block and press ``<LocalLeader>a`` (or run
``:B4Adopt``). The ``|`` prefix is stripped and the reviewer attribution
and ``via:`` provenance lines are removed, leaving just the comment text
in place under the same diff line, ready for you to edit. Once adopted it
is treated like any comment you wrote and is included when you send.

*Emacs*

Add this to your ``~/.emacs.d/init.el`` or ``~/.emacs``::

    (load "/path/to/b4/misc/emacs/b4-review-mode.el")

The mode is automatically activated for ``*.b4-review.eml`` files. It
provides the same trimming and adopting helpers as the Vim ftplugin:

===========  ========================================
Key          Action
===========  ========================================
``C-c C-k``  Delete the hunk under point
``C-c C-b``  Delete the uncommented hunks above
``C-c C-a``  Adopt the ``|`` comment as your own
``C-c C-x``  Insert a ``>--cut--`` marker below point
===========  ========================================

These run the ``b4-review-delete-hunk``, ``b4-review-delete-hunks-before``,
``b4-review-adopt-comment`` and ``b4-review-add-cut`` commands
respectively. The trimming commands leave a ``[ ... NN lines skipped ... ]``
marker where context was removed; ``undo`` restores it.

As in Vim, only the trimming commands leave a marker by default. The same
two settings tune the feature, customizable with ``M-x customize-group
RET b4-review`` or set directly in your init file:

``b4-review-skipped-marker``
    Master switch, ``t`` by default. Set it to ``nil`` to disable the
    whole skip-marker feature — the commands and the auto-marker —
    leaving only syntax highlighting and comment adoption.

``b4-review-auto-marker``
    ``nil`` by default. Set it to ``t`` to also leave a marker when you
    delete quoted lines with ordinary editing commands — ``kill-region``,
    ``kill-whole-line``, evil ``dd`` and so on — not just the commands.
    (Requires the master switch to be on.)

**Per-patch states**

Each patch in the series can be marked with a state to help you track
your review progress:

==========  ======  ======  =======================================================
State       Marker  Key     Meaning
==========  ======  ======  =======================================================
*(none)*    |sp|    —       Not yet reviewed
Unchanged   ``≡``   —       Patch identical to prior revision (auto, on upgrade)
External    ``±``   —       External reviewers have inline comments (auto)
Draft       ``✎``   —       You have comments, a reply, or a nack trailer (auto)
Done        ``✓``   ``d``   Review complete, include in outgoing emails (also auto)
Skip        ``✕``   ``x``   Intentionally skipped; any replies are still sent
Landed      ``↓``   —       Already in a checked remote; handled like skip (auto)
==========  ======  ======  =======================================================

.. |sp| unicode:: U+0020

The marker column shows the highest-priority state that applies. For
example, if external reviewers have commented but you have not yet
reviewed, the marker shows ``±``; once you add your own comments it
changes to ``✎``.  The ``≡`` marker is set automatically when upgrading
a series to a newer revision — it indicates that the patch content has
not changed, giving you a visual cue to focus on patches that did.  Any
review action (adding a trailer, reply, or comment) supersedes it.

If you had already reviewed some of the patches on the list *before*
tracking the series in ``b4 review`` — by replying with a ``Reviewed-by``
or ``Acked-by`` from your own address — those patches are detected from
the thread follow-ups and marked ``✓`` Done automatically, so you can see
at a glance what is left to look at.  This is a low-priority cue: it is
derived fresh each time the series loads and is never re-sent, and any
manual action (skip, an in-progress comment or reply, or a ``Nacked-by``
you sent) takes precedence over it.

Pressing ``d`` or ``x`` toggles the state for the current patch. The
patch list on the left shows the state visually: done patches appear in
bold, skipped, landed and unchanged patches appear dimmed. Press ``H`` to
hide skipped and landed patches from the list — useful for large series
where many patches are irrelevant to your review.

Skipping a patch keeps it out of a take, not out of the conversation:
any unsent replies, comments, or trailers on skipped patches are still
included when previewing and sending review emails, so you can explain
why you are not taking a patch. For the same reason, ``H`` keeps
skipped patches with something left to send in the list, and the send
confirmation marks their emails as ``(skipped)``. To hold back a draft
on a skipped patch, delete the draft.

When taking patches via cherry-pick, skipped and landed patches are
pre-deselected in the patch selection dialog.

.. _review_quick_send:

**Sending with drafts left**

You do not have to mark each patch done before you send. Press
``Ctrl-y`` in review mode or in email mode. If any patch is still a
draft, the confirmation asks::

    Mark these as done and send your reply?

and lists those patches, followed by the usual summary of the emails.
Two kinds of draft get a note, because sending changes more than you
might expect:

* ``(un-marked)`` — you pressed ``d`` to un-mark this patch, to say you
  were still working on it.
* ``(NACK)`` — your review of this patch has a ``Nacked-by`` trailer.

Press ``y`` to send. The listed patches become done only after the mail
goes out. If you cancel, if sending fails, or if you run with
``--email-dry-run``, they stay drafts. When you press ``Ctrl-y`` in
review mode, you can also press ``e`` to go to email mode and read the
emails first.

**Follow-up messages**

Press ``f`` to load and display follow-up messages for the series being
reviewed. B4 first checks the locally cached thread (stored as a git
blob in the review branch); if no local copy exists, it fetches from
lore in the background. The ``f`` key is a toggle — pressing it again
hides the follow-up display.

Follow-up messages appear as coloured panels below the diff, showing
threading depth (replies indented visually), along with From, Date, and
Message-ID headers for easy cross-referencing with your mail client.
Each panel shows the reviewer's full name in the title.

When follow-ups contain inline diff review comments (quoted diff lines
with unquoted reviewer comments), b4 extracts and resolves them against
the real diff so they display at the correct position inline, alongside
your own comments. This works for any follow-up that uses the standard
mailing-list code review format.

You can click a follow-up panel header (marked with ↩) to compose a
quick reply directly from the review interface. B4 opens ``$EDITOR``
with the quoted message and constructs a proper reply-to-all email with
correct threading headers.

Patchwork integration
~~~~~~~~~~~~~~~~~~~~~
If your project uses a Patchwork server (see :ref:`patchwork_settings`),
press ``p`` in the tracking list to open the Patchwork browser. From
there you can:

* Browse series from your Patchwork project (by default those in the
  ``new`` or ``under-review`` state; see :term:`b4.pw-show-states`)
* View a series thread (``Enter``)
* View CI check details for a series (``c``)
* Track a series directly from the Patchwork list (``t``)
* Set or change the Patchwork state for a series (``s``)
* Change the Patchwork delegate for a series (``d``)
* Hide and unhide series (``h``/``u``)
* Toggle display of hidden series (``H``)
* Refresh the series list from Patchwork (``r``)
* Filter the list with a mutt-style pattern (``l``)
* Show keybinding help (``?``)

Each series in the listing shows a coloured CI status indicator when
Patchwork has check results: green for pass, red for fail or warning,
and dim for pending. Press ``c`` to open a detailed view of all CI
checks grouped by patch, showing the check context, description, and a
link to the full CI results.

To set the state of many series at once, mark them first (``space``, or
``Ctrl-a`` to mark all), then press ``s``. B4 asks you to confirm before it
changes anything. While the states are being set, press ``Esc`` to stop
after the current patch.

Press ``d`` to delegate a series to another project maintainer, or to
clear its delegate. Patchwork only accepts project maintainers as
delegates, so the list offers only those. Like ``s``, it acts on every
marked series when any are marked.

B4 also keeps Patchwork up to date as you work through the review
lifecycle. This works for any tracked series that Patchwork knows
about, not only the series you track from the Patchwork browser. B4
finds the series in Patchwork by its message-id the first time it is
needed.

* Checking out a series sets :term:`b4.pw-review-state`
* Taking a series as accepted sets :term:`b4.pw-accept-state`
* Archiving a series after the thank-you sets
  :term:`b4.pw-accept-state` and archives it in Patchwork
* Archiving a series manually, or when you upgrade to a newer
  revision, only archives it in Patchwork; the state stays the same

If one of these settings is not set, b4 does not change that state in
Patchwork. This is the same behaviour as ``b4 am`` and ``b4 ty``.

Taking action
-------------

Upgrading to a newer revision
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Press ``u`` to update the selected series (or ``U`` for all series) and
discover new revisions. Updating only *records* what it finds — it
never changes a series' status behind your back. When a newer revision
is known, b4 lets you know in several ways: the row gets an ``↑``
suffix flag in the tracking list, the Revisions line in the details
panel shows *(vN available — upgrade with [a]ction)*, a ``waiting``
series surfaces back into the Active group, and the ``up:`` limit
token can filter the list down to just the upgradable series. Updating
also checks which patches have landed elsewhere (see
:ref:`review_landed`).

Upgrading itself is always an explicit action: open the action menu
(``a``) and select **Upgrade**. Availability depends only on a newer
revision being known — the series can be in reviewing, replied,
partial, waiting, or even new. For a series with a review branch, b4
will:

1. Save your review comments on each patch, keyed by stable patch-id.
2. Archive the current revision (creating a ``.tar.gz`` backup).
3. Fetch and check out the new revision.
4. Restore your comments onto patches whose content did not change.

When more than one newer revision is known, b4 first asks which one to
upgrade to. The newest revision is selected by default, so pressing
Enter takes you to the latest version of the series.

The upgraded series lands back in ``reviewing``, so upgrading a
``waiting`` series returns it to active review in one step. A series
that never had a review branch created (for example, one marked
waiting straight from ``new``) simply switches its recorded revision
without touching git.

Comments on patches that were modified between revisions are not carried
over, since those patches need fresh review. Cover letter reviews are
also not carried over, as they are specific to the previous revision.

.. _review_landed:

Patches that landed elsewhere
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
A series that touches several subsystems is often taken in parts: each
maintainer applies the patches for their own tree. b4 can recognize the
patches that are already in a tree you follow, so you do not review or
take them again. List the remotes to check in
:term:`b4.review-check-landed` — for kernel work, a ``linux-next``
remote covers most subsystem trees at once.

Each update (``u``, ``U`` or ``b4 review cron``) reads the
remote-tracking branches of those remotes. b4 never fetches for this:
run ``git fetch`` yourself to bring them up to date. A patch counts as
landed only on exact evidence, because landed patches are taken out of
review without you looking at them:

* a commit with a ``Link:`` or ``Message-ID:`` trailer naming the
  posted patch, as ``b4 am -l`` and ``b4 am -i`` add, even if the
  maintainer edited the patch; or
* a commit with the same subject and exactly the same diff.

A commit that only has the same subject does not count. Such a patch
stays up for review, which is safe: a wrong match would hide a patch
from you.

Landed patches get the ``↓`` marker in the review interface and are
handled like skipped ones: ``H`` hides them, a cherry-pick take leaves
them out, and review agents are told not to review them. Anything you
did to a patch yourself — a state, a comment, a reply — wins over
landed, so landed never hides your own work.

A landed patch is in one of the checked remotes, which does not mean
that it is in the branch you apply to. If the patches you take depend
on a landed one that your branch does not have yet, select it again in
the patch selection dialog, or take the rest once your branch has it.

What has landed depends on the remotes of the repository you work in,
so b4 keeps it in its local database and not in the tracking commit:
a review branch you sync to another machine does not carry it along.
Scripts and review agents can ask for the landed patches of a review
branch with ``b4 review show-info <branch>:landed-patches``, which
prints their numbers separated by spaces.

When every patch of a series has landed, the tracking list shows the
series as ``↓`` landed and sorts it with the inactive series; you can
then archive it. The details panel lists the landed patches of partly
landed series. Landed is a display state and is never stored: it only
replaces new, reviewing, replied and waiting, so a series you already
took keeps its accepted, partial, queued or thanked status.

A landed series must have nothing left for you to do, so a series
keeps its own status and place in the list, even when every patch has
landed, if:

* a newer revision of it is known, because that revision has not
  landed and may need your attention; or
* you have anything unsent on its review branch: comments, a reply or
  a trailer. Send or delete them and the series shows as landed.

The details panel still lists the landed patches of such a series.

The check is repeated on every update, so a patch that drops out of a
remote again (linux-next is rebuilt daily) is no longer landed. If the
remotes cannot be read, the previous result is kept.

.. _review_link_revision:

Linking a revision manually
~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: v0.16

B4 discovers revisions automatically using the series change-id and
in-reply-to threading. When that fails — for example, a submitter sent
v2 to a different mailing list, used a new cover letter without proper
threading, or forgot to reply-to the v1 cover — you can link a revision
by hand.

Open the action menu (``a``) and select **Link a revision** (``l``).
B4 prompts for a message-id or lore URL, then fetches the corresponding
series in the background. A confirmation screen shows the revision number,
subject, patch count, and sender so you can verify it is the right posting
before committing.

If the fetched series has the same revision number as one already
recorded, the confirmation screen warns of the collision. If it matches
a series already tracked under a different change-id (a stray duplicate),
b4 warns that the duplicate will be absorbed and the standalone tracking
entry removed.

Press ``Ctrl-y`` to record the link, or ``Escape`` to cancel without
making any changes.

Applying patches (take)
~~~~~~~~~~~~~~~~~~~~~~~
Open the action menu (``a``) and select **Take** to apply a reviewed series.
The take flow has three steps:

**Step 1 — Choose method and options.** B4 offers three take methods:

* **Merge** — creates a merge commit using the cover letter as the
  commit message template. Per-commit ``Signed-off-by`` and ``Link:``
  trailers are applied to each patch individually.
* **Linear** (git-am) — applies patches linearly with ``git am``.
* **Cherry-pick** — cherry-picks individual patches (you can select
  which ones in the next step). Skipped patches are pre-deselected.

Unless :term:`b4.review-default-take-method` is set, the method is
pre-selected heuristically: ``merge`` for multi-patch series with a
cover letter, ``linear`` otherwise. When the author sent no cover
letter, the dialog shows a *No cover letter provided by the author*
note, since the merge method would have no cover letter to build the
merge commit message from.

The dialog suggests recently used target branches, with the configured
:term:`b4.review-target-branch` always included. You can also type a
branch name directly. Toggle the ``Signed-off-by`` and ``Link:``
checkboxes to add those trailers to each commit. The *thank and
archive on delivery* checkbox chains the take into the thank-you and
archive steps (see :ref:`thank and archive in one motion
<review_take_thank_archive>`); set
:term:`b4.review-thank-and-archive` to make it start checked. Press
``Ctrl-y`` to continue, or ``Escape`` to cancel.

With the merge method, the dialog also has a *Merge base* field. This
is where b4 applies the series before merging it into the target
branch. Leave it empty to use the nearest annotated tag in the target
branch's history. This is usually a release, such as ``v7.3-rc6`` or
``myproject-2.4``. Every tree has the release tags, so other maintainers
can merge the same commits later without pulling in anything else from
your tree. B4 skips lightweight tags, because those are usually personal
bookmarks. If the series does not apply cleanly on that tag, or there is
no annotated tag, b4 uses the target branch itself. You can also type a
branch, tag, or commit, or ``_tag`` to use the nearest annotated tag
with no fallback. The base you reviewed on and
the ``base-commit:`` of the series are not used, because they often
point into linux-next.

**Step 2 — Select patches** (cherry-pick only). When cherry-pick is
selected, a patch selection dialog lets you choose which patches to
apply. Skipped patches are pre-deselected. Press ``Ctrl-y`` to
continue.

**Step 3 — Confirm.** A confirmation screen runs a test apply in the
background (using a temporary sparse worktree) and shows the result:
green for clean, red with details if it fails. The screen also shows
the series subject, method, and target branch as a final sanity check.
For a merge, it also shows the merge base with its commit subject, and
says why when b4 had to skip the tag. The take then uses exactly
this commit, even if the target branch moves in the meantime, so you
cannot confirm a merge until the test apply has finished.
Toggle ``Mark as accepted`` to update the series status after the take.
Press ``Ctrl-y`` to proceed with the actual take, or ``Escape`` to back
out without making any changes.

**Partial takes (cherry-pick only)**. When you cherry-pick only a subset
of the series' patches, b4 computes coverage and sets the status to
``partial`` (◐) rather than ``accepted``. The review branch stays alive,
the series remains in the active working set, and new revisions are
ingested as normal. When you later take the remaining patches — completing
coverage — b4 automatically promotes the status from ``partial`` to
``accepted``, at which point the thank/archive flow becomes available.

.. _review_take_thank_archive:

**Thank and archive in one motion**

When the *thank and archive on delivery* checkbox is enabled and the
take leaves the series fully ``accepted``, the thank-you preview opens
automatically after the take completes. From there the flow is the
usual one — **Send** (``Ctrl-y``) or **Queue** (``W``) — and a successful
delivery also archives the series:

* a directly sent thank-you archives the series immediately;
* a queued thank-you archives it when the message is actually
  delivered — on the next queue delivery from the TUI (``T`` → ``T``)
  or by ``b4 review cron``. The intent is recorded as an
  ``X-B4-Archive-After-Send`` header in the queue file, alongside the
  ``X-Check-*`` headers.

The archive is skipped — leaving the series ``thanked`` — when it is no
longer clearly safe: a newer revision of the series has appeared in
the meantime (use **Upgrade to newer revision** from the action menu
to start reviewing it), or the series status changed after the message
was queued (for example, you returned it to reviewing). Cancelling the
thank-you preview with ``Escape`` aborts the chain and the series
simply stays ``accepted``.

Partial takes never chain: the thank-you and archive steps stay manual
while patches remain untaken.

.. _review_conflict_resolution:

Conflict resolution
~~~~~~~~~~~~~~~~~~~~
Several TUI operations apply patches and can encounter conflicts:

* **Checking out a series for review** (``r`` from the tracking list)
* **Upgrading to a newer revision** (Upgrade from the action menu)
* **Taking patches** (Take from the action menu)
* **Rebasing** (Rebase from the action menu)

The first three use ``git am`` with three-way merge (``git am -3``),
which resolves many conflicts automatically. When the patches come
from lore and the referenced blobs are not already in your repository,
b4 creates a temporary fake commit range so the three-way merge can
find them. If the blobs are already present in your tree, this step is
skipped.

When a conflict does occur, b4 suspends the TUI and drops you into an
interactive shell so you can resolve it. The workflow depends on the
operation:

**For checkout and upgrade** — the shell opens inside the temporary
worktree where the conflict happened:

* Inspect the conflict with ``git diff`` or ``git status``
* Edit the affected files to resolve the conflict
* Stage your fixes with ``git add``
* Run ``git am --continue`` to finish applying
* Type ``exit`` to return to the TUI

If you can't resolve the conflict, run ``git am --abort`` and then
``exit``. B4 cleans up the worktree and returns you to the TUI without
making any changes to your branch.

**For take (any method)** — patches are applied in whichever worktree
has the target branch checked out, or in a throwaway worktree when the
branch is not checked out anywhere; the checkout you are running the
TUI from is never touched. The conflict shell opens in that worktree.
With the linear or cherry-pick method, resolve and finish with ``git
am --continue`` (or back out with ``git am --abort``). With the merge
method, the conflicted merge is left in progress: resolve, stage with
``git add``, and run ``git merge --continue`` (or back out with ``git
merge --abort``).

If you leave the shell without finishing either way, b4 aborts the
in-progress operation so a real checkout is never left mid-conflict; a
throwaway worktree is instead kept so you can finish by hand. A take
also refuses to start when the target worktree already has an
operation in progress or unmerged files — from an earlier abandoned
resolution or your own unfinished work — and tells you what to clean
up first rather than discarding it.

**For rebase** — the shell opens in your repository directory with a
``git rebase`` in progress:

* Inspect the conflict with ``git diff`` or ``git status``
* Edit the affected files to resolve the conflict
* Stage your fixes with ``git add``
* Run ``git rebase --continue`` to move to the next patch
* Repeat if further patches conflict
* Type ``exit`` to return to the TUI

If you can't resolve the conflict, run ``git rebase --abort`` and then
``exit``. B4 returns you to the TUI without making any changes.

Rebasing
~~~~~~~~
Open the action menu (``a``) and select **Rebase** to rebase the review
branch onto a target branch. The dialog suggests recently used branches
(same as the Take dialog). Press ``Ctrl-y`` to confirm, or ``Escape``
to cancel. B4 first tests applicability in a temporary worktree before
performing the actual rebase.

Range-diff
~~~~~~~~~~
Press ``d`` to compare two revisions of the series using ``git
range-diff``. B4 fetches the comparison revision from lore if needed.

Thank-you
~~~~~~~~~
Open the action menu (``a``) on an accepted **or partial** series and
select **Thank** to compose and send a thank-you note to the contributor.
Sending a thank-you for a ``partial`` series acknowledges the patches
that have already landed without affecting the review of the remaining
patches. A preview
screen shows the generated message with keybindings to **Send**
(``Ctrl-y``), **Edit** (``e``), or **Cancel** (``Escape``).

.. _thanks_queue:

**Queuing thanks for delayed delivery**

When the thank-you message links to its commits, the thank-you
preview also offers a **Queue** option (``W``). This is the case when
you set :term:`b4.thanks-commit-url-mask`, and also when the tree you
apply to is on git.kernel.org, github.com or gitlab.com, because b4
then builds the links itself. Queuing writes the
message as an RFC 2822 file in ``.git/b4-review/queue/`` instead of
sending it immediately. This is useful when you want to push your
commits to a public tree before sending thank-you messages — the
message references commit URLs that may not resolve until the push is
complete.

Files are named ``{change-id}-v{revision}.msg`` and the check target is
recorded as ``X-Check-URL``, ``X-Check-Commit``, ``X-Check-Repo`` and
``X-Check-Branch`` headers, so you can inspect or hand-edit queued
messages with any mail tool.

The series remains in ``accepted`` status while its thank-you message is
queued. The title bar shows a queue count indicator on the right side
(e.g. ``3 queued``) and the ``T`` keybinding appears in the footer.

Press ``T`` to open the queue viewer, which lists all pending messages
with their subjects and target URLs. From this screen, press ``T``
again to attempt delivery: b4 verifies that each queued message's
commit is reachable from the branch named in the thank-you message
(``git ls-remote`` against the per-remote ``b4-check-repo`` setting,
:term:`b4.thanks-check-repo`, the URL of the remote the target branch
tracks, or a repository URL derived from the commit URL — in that
order), and delivers the message via SMTP once the commit is pushed.
Reachability matters because hosts with shared object storage (such as
git.kernel.org and github) can serve commit pages for objects that
were pushed to a sibling repository but never published in the checked
one. When no repository URL is available, b4 falls back to checking
the commit URL with an HTTP HEAD request. Successfully delivered
messages are moved to ``.git/b4-review/queue/sent/`` and their series
are automatically marked as ``thanked``.

When running with ``--email-dry-run``, queued messages are written to
``.git/b4-review/queue/dryrun/`` and the commit URL check is skipped,
allowing end-to-end testing of the queue workflow without sending real
email.

Archive and abandon
~~~~~~~~~~~~~~~~~~~
Open the action menu (``a``) and select **Archive** to archive a
completed series (creates a ``.tar.gz`` in
``$XDG_DATA_HOME/b4/review-archived/``). Select **Abandon** to delete
the series and review branch entirely.

To abandon all tracked series already in the ``gone`` state, run::

    b4 review cleanup

Use ``b4 review cleanup --dry-run`` to list the affected series without
deleting any tracking records.

.. _snooze_details:

Snoozing a series
~~~~~~~~~~~~~~~~~
When you want to defer a series — perhaps waiting for a release
candidate or simply clearing your queue — open the action menu (``a``)
and select **Snooze**. The snooze dialog offers three modes:

* **Duration** — relative time like ``2w`` (2 weeks), ``30d`` (30 days),
  or ``3m`` (3 months).
* **Date** — an absolute date in ``YYYY-MM-DD`` format.
* **Tag** — a git tag name such as ``v6.15-rc3``. The series wakes up
  when that tag appears in the repository.

Snoozed series move to a separate **Snoozed** group in the tracking
list and are skipped during ``U`` (update-all). The review branch is
preserved so you can pick up exactly where you left off.

When the snooze condition is met — the date passes or the tag appears
— the series automatically wakes up and returns to its previous status
the next time the TUI loads. You can also wake a series manually via
the action menu (**Unsnooze**).

The snooze dialog remembers your last choice within a session, so if
you are snoozing several series with the same settings the fields are
pre-populated.

Working across multiple machines
--------------------------------

Because review state is stored in ``b4/review/*`` git branches, it can
be synchronised between machines using any git remote. This makes it
straightforward to start reviewing a series on one machine and continue
on another, or to keep a laptop and a workstation in sync.

Setting up a sync remote
~~~~~~~~~~~~~~~~~~~~~~~~~

Configure a dedicated remote pointing to a repository accessible from
all your machines::

    git remote add review-sync git@example.com:linux-review.git

Then configure push and fetch refspecs so that only ``b4/review/*``
branches are transferred::

    git config --add remote.review-sync.push  '+refs/heads/b4/review/*:refs/heads/b4/review/*'
    git config --add remote.review-sync.fetch  'refs/heads/b4/review/*:refs/heads/b4/review/*'

The ``+`` prefix in the push refspec enables force-push, which is
required because the tracking commit at the tip of each review branch is
replaced in-place whenever the series status changes.

.. warning::

   Review branches may contain unpublished comments, draft responses, or
   early-stage review notes that you would not want to share publicly.
   Make sure the remote repository is not publicly accessible if you want
   to keep your in-progress review work private.

Syncing your review branches
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

After a review session, push all your review branches in one command::

    git push review-sync

Add ``--prune`` to also remove remote branches that you have abandoned
or archived locally::

    git push --prune review-sync

On another machine, fetch the latest branches::

    git fetch review-sync

Then launch the TUI as normal — a rescan runs automatically in the
background and detects any branches whose HEAD commit changed since the
last fetch, updating the tracking database to reflect their current
state::

    b4 review tui

.. note::

   The TUI compares the HEAD commit SHA of each ``b4/review/*`` branch
   against a cached value in the database. Only branches that have
   actually changed are re-read, so the background rescan adds no
   perceptible delay even in large repositories.

.. _review_list:

Listing what is already tracked (b4 review list)
------------------------------------------------
``b4 review list`` prints the series b4 is already tracking::

    b4 review list

Run from within an enrolled repository it lists that project; run from
anywhere else it lists every known project. ``-i`` (repeatable) picks
specific projects regardless of the current directory, and
``--all-projects`` forces the full sweep even from inside a repository::

    b4 review list -i linux-subsystemA -i linux-subsystemB
    b4 review list --all-projects

Archived series are left out by default, since a listing of what is on
your plate should not be buried under everything you ever finished.
``--status`` (repeatable) filters explicitly, and ``--status all``
disables the filter::

    b4 review list --status new --status waiting
    b4 review list --status all

An unknown status is rejected outright rather than quietly matching
nothing — this listing is meant to be subtracted from a set of
candidates, so a typo that yielded an empty result would silently
re-propose everything.

.. _review_list_json:

Building an exclusion set
~~~~~~~~~~~~~~~~~~~~~~~~~
``-j/--json`` turns the command into a scripting surface, emitting an
array of objects — one per tracked (change-id, revision) — with the
same fields the TUI listing uses, plus two more:

``identifier``
  the project the series belongs to, so output stays attributable when
  several projects are listed at once.

``message_ids``
  **every** message-id known for the series: the cover letter of each
  known revision *and* each individual patch.

That second field is the one that matters for automation. The obvious
approach — dedup on the series' own ``message_id`` — misses far more
than it catches, because a search hit can land on any message in a
series. On this project's own tracking database, the series cover
letters account for 46 message-ids while the member patches account for
156; excluding on the cover alone would re-propose a series the moment
a hit landed on ``[PATCH 3/7]``.

So a script that wants to show only what is *not* already being handled
subtracts the union::

    b4 review list --all-projects --status all -j \
        | jq -r '.[].message_ids[]' | sort -u > tracked.txt

and filters its candidates against that. Note the ``--status all``: the
default filter omits archived series, which is right for a human asking
"what is on my plate" but exactly wrong here, since archived is the state
that means *done, stop showing me this*. Without it the exclusion set is
missing everything ever finished, and every archived series gets
re-proposed. This is the local half of a
workflow whose other half — finding candidates in the archives — runs
elsewhere; the message-id is the token both halves share, and
``b4 review track`` accepts one directly::

    b4 review track <message-id>

The two things that can go wrong before any listing happens — a project
identifier with no tracking database, and no tracking database at all —
are reported on stdout as a JSON object when ``-j`` is in effect, with
the exit code set to 1::

    {
      "error": "no-project",
      "message": "No tracking database for identifier: nosuchproject"
    }

The slugs are ``no-project`` and ``no-tracking-db``, and ``b4 bugs list``
uses the same shape for its own preconditions, so stdout is never
silently empty on failure — which is what would otherwise make a failure
indistinguishable from "nothing is tracked".

.. _review_cron:

Non-interactive maintenance (b4 review cron)
--------------------------------------------
Everything the TUI does periodically can also run from a scheduler or
a script, without the TUI open::

    b4 review cron

With no flags, this runs the full maintenance sweep:

* wake up snoozed series whose date has passed or whose target tag now
  exists;
* rescan local review branches (same as the pre-update rescan in the
  TUI);
* fetch threads and update revisions/trailers for every tracked series
  (same as ``U`` in the TUI);
* deliver queued thank-you messages whose commits are now published
  (same as ``T`` → ``T`` in the TUI; see :ref:`the thanks queue
  <thanks_queue>`).

Pass ``--update`` or ``--deliver-queue`` to run only one of the two
task groups. ``--dry-run`` skips the update entirely and reports what
the queue delivery *would* do — including the publication check — which
is handy for verifying that b4 detects your pushes::

    b4 review cron --deliver-queue --dry-run

Unlike the TUI, cron does not patatt-sign the thank-you messages it
delivers: timer processes usually have no access to agents or
passphrase-protected keys, and a signature adds little to a thank-you
note. If your signing setup works headless (e.g. a plain ed25519
patatt key), pass ``--sign`` to restore the TUI behaviour.

Cron is quiet when there is nothing to report, so a scheduler that
mails command output (like cron itself) only bothers you when
something actually happened. The progress narration you would see
when running the same tasks interactively is suppressed; only
summaries, deliveries and errors are printed. Messages held back by
the publication check do not count as news; use ``--dry-run`` to see
them, and ``b4 -d review cron`` to see the full narration.

Concurrency is safe by design: the update sweep and the queue delivery
each hold a lock shared with the TUI, so a cron run overlapping an
interactive session (or another cron run) skips the busy task with a
note and exits 0. You never need to worry about a timer firing while
you are in the TUI — the worst case is a "not delivered twice" outcome,
never a "delivered twice" one.

Project selection and repositories
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Run from within an enrolled repository, cron works on that project,
like the TUI. Run from anywhere else — which is where schedulers
start — it sweeps *every* known project, so timers require no
working-directory setup. To pick specific projects regardless of the
current directory, pass ``-i`` (repeatable)::

    b4 review cron -i linux-subsystemA -i linux-subsystemB

B4 finds each project's repository through a recorded path: it is
saved when you enroll, and refreshed whenever ``b4 review tui`` or
``b4 review cron`` runs from within the repository. Projects enrolled
with an older b4 need one such run before cron can find their
repository; until then they get a database-only update and a warning
that queue delivery was skipped.

Repository-local git configuration (``b4.*``, ``user.*`` and
``sendemail.*`` settings, and the toplevel ``.b4-config`` file) is
reloaded for each project as the sweep enters it, so per-repository
settings like :term:`b4.thanks-check-repo` or a per-project sendemail
identity work the same as when running from within the repository.

Scheduling with a systemd timer
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Create ``~/.config/systemd/user/b4-review-cron.service``:

.. code-block:: ini

    [Unit]
    Description=b4 review periodic maintenance

    [Service]
    Type=oneshot
    # Sweeps all enrolled projects; add -i identifier to limit
    ExecStart=/usr/bin/b4 review cron

and ``~/.config/systemd/user/b4-review-cron.timer``:

.. code-block:: ini

    [Unit]
    Description=Run b4 review maintenance every 30 minutes

    [Timer]
    OnBootSec=5min
    OnUnitActiveSec=30min

    [Install]
    WantedBy=timers.target

Then enable it::

    systemctl --user daemon-reload
    systemctl --user enable --now b4-review-cron.timer

Check the output of past runs with::

    journalctl --user -u b4-review-cron.service

A classic crontab entry works just as well::

    */30 * * * * b4 review cron

Kicking the queue after a push
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Git has no client-side post-push hook, so the usual way to deliver
queued thanks right after pushing is a wrapper or alias::

    git push korg && b4 review cron --deliver-queue

Since this runs from within the repository you just pushed, it
delivers that project's queue only.

If your push lands on the public replica with a delay, messages that
are not yet visible simply stay queued — the next cron sweep delivers
them once the publication check passes.

Optional flags
--------------

``b4 review enroll``
~~~~~~~~~~~~~~~~~~~~
``repo_path``
  Path to the git repository to enrol (default: current directory).

``-i IDENTIFIER, --identifier IDENTIFIER``
  Project identifier (default: repository directory name).

``b4 review track``
~~~~~~~~~~~~~~~~~~~
``series_id``
  Series identifier: a message-id, URL, or change-id. Alternatively,
  pipe a message on stdin.

``-i IDENTIFIER, --identifier IDENTIFIER``
  Project identifier (required if not in an enrolled repository).

``b4 review list``
~~~~~~~~~~~~~~~~~~
``-i IDENTIFIER, --identifier IDENTIFIER``
  Limit the listing to this project identifier; may be given multiple
  times (default: the enrolled repository containing the current
  directory, or all known projects when not inside one).

``--all-projects``
  List tracked series from every known project, even when run from
  inside an enrolled repository.

``--status STATUS``
  Only list series with this status; may be given multiple times. One of
  ``new``, ``reviewing``, ``replied``, ``waiting``, ``accepted``,
  ``partial``, ``queued``, ``snoozed``, ``thanked``, ``landed``, ``gone``,
  ``archived``, or ``all``. Defaults to everything except ``archived``.
  ``landed`` lists the series the tracking list shows as landed (see
  :ref:`review_landed`); they also match their stored status.

``-j, --json``
  Output a JSON array instead of the human-readable listing. See
  :ref:`review_list_json`.

``b4 review cleanup``
~~~~~~~~~~~~~~~~~~~~~
``-i IDENTIFIER, --identifier IDENTIFIER``
  Project identifier (required if not in an enrolled repository).

``--dry-run``
  List the ``gone`` series that would be abandoned without changing the
  tracking database.

``b4 review tui``
~~~~~~~~~~~~~~~~~
``-i IDENTIFIER, --identifier IDENTIFIER``
  Project identifier (required if not in an enrolled repository).

``--email-dry-run``
  Show all email dialogs and perform status transitions as normal, but
  print messages to stdout instead of sending them. Useful for testing
  the full review workflow without actually delivering emails.

``--no-sign``
  Do not patatt-sign outgoing review emails. By default, review replies,
  follow-up replies, and thank-you messages are signed with your
  configured attestation key (same as ``b4 send``). This flag disables
  signing for the current session. Can also be set permanently via
  :term:`b4.review-no-patatt-sign` (see :ref:`review_settings`).

``--no-mouse``
  Disable mouse support in the TUI. This allows the terminal's native
  text selection to work normally. Can also be set permanently via
  :term:`b4.review-tui-disable-mouse` (see :ref:`review_settings`).

``b4 review show-info``
~~~~~~~~~~~~~~~~~~~~~~~
Displays review branch metadata in a format suitable for scripting
and CI integration. The output includes change-id, revision, status,
commit SHAs, and other tracking data. The ``landed-patches`` key lists
the numbers of the patches that have already landed elsewhere (see
:ref:`review_landed`).

``PARAM``
  Optional parameter in the form ``[branch:]key``. The parameter can
  be one of the following:

  - **key name** to show just a specific value from the current branch
  - **branch name** to show all info about a specific branch
  - **branch name:key name** to show a specific value from a specific
    branch

  Branch names can be given in full (``b4/review/change-id``) or as a
  shorthand (``change-id``), which is automatically expanded to
  ``b4/review/change-id``.

  For example, to show the ``base-commit`` of a specific review
  branch::

      b4 review show-info b4/review/20250310-foo-bar:base-commit

  Or using the shorthand::

      b4 review show-info 20250310-foo-bar:base-commit

  To show all values for a specific branch::

      b4 review show-info b4/review/20250310-foo-bar

  To show the ``series-range`` for the current branch::

      b4 review show-info :series-range

  To show all values for the current branch::

      b4 review show-info

``-l, --list``
  List all review branches with a summary of each (branch name,
  change-id, status, subject, sender, revision, patch count, and
  completeness).

  ::

      b4 review show-info --list

``-j, --json``
  Output in JSON format. Can be combined with ``--list`` to produce a
  JSON array of all branches, or used alone for a single branch::

      b4 review show-info --json
      b4 review show-info --list --json

``b4 review cron``
~~~~~~~~~~~~~~~~~~
Runs periodic review maintenance non-interactively (see
:ref:`review_cron`). With no task flags, runs everything.

``-i IDENTIFIER, --identifier IDENTIFIER``
  Limit the run to this project identifier; may be given multiple
  times (default: the enrolled repository containing the current
  directory, or all known projects when not inside one).

``--update``
  Rescan branches, update all tracked series, and wake expired
  snoozes.

``--deliver-queue``
  Deliver queued thank-you messages whose commits are now published.

``--dry-run``
  Only report what would be delivered from the queue; skip the series
  update.

``--sign``
  Patatt-sign outgoing thank-you messages. Unlike the TUI, cron does
  not sign by default, because signing keys are usually not available
  to timer processes.

The available keys are:

========================  ================================================
Key                       Description
========================  ================================================
``branch``                Full branch name
``change-id``             Series change-id
``revision``              Current revision number
``status``                Review status (new, reviewing, accepted, etc.)
``identifier``            Project identifier
``subject``               Series subject line
``sender``                Author in ``Name <email>`` format
``link``                  Link to the series on the mailing list
``base-commit``           Base commit SHA
``first-patch-commit``    SHA of the first patch commit
``series-range``          Commit range of the patch commits
``num-patches``           Number of patch commits
``num-prereqs``           Number of prerequisite commits
``complete``              Whether all expected patches were received
``target-branch``         Per-series target branch (or config default)
``commit-HASH``           Subject of each patch commit (dynamic keys)
========================  ================================================

.. versionadded:: v0.15

.. _ci_check_protocol:

CI check integration
--------------------

Both the tracking list (``c``) and the review app (``c``) support
running CI checks on a series. Results are displayed in a matrix modal showing each
patch as a row and each check tool as a column, with colour-coded
status indicators. Press ``Enter`` on a row to drill into detailed
results, or ``R`` to force a re-run that bypasses the cache.

Check results are cached in a SQLite database
(``$XDG_DATA_HOME/b4/review/ci.sqlite3``) keyed by message-id and
tool name, so re-running checks shows cached results instantly.
KernelCI checks always fetch a fresh snapshot instead of using this cache.

Built-in handlers
~~~~~~~~~~~~~~~~~

B4 includes built-in check handlers that require no external
scripts:

``_builtin_checkpatch``
  Runs ``scripts/checkpatch.pl`` from your source tree against each
  patch. Auto-detected when no :term:`b4.review-perpatch-check-cmd` is
  configured and ``scripts/checkpatch.pl`` exists and is executable.
  When a complaint is about a line in the commit message, the detail
  view echoes the offending line underneath it, the way checkpatch does
  on the command line, so you don't have to go hunting for it.

``_builtin_patchwork``
  Queries the Patchwork REST API for CI check results on each patch.
  Auto-enabled when :term:`b4.pw-url` and :term:`b4.pw-project` are
  configured. Individual check contexts (e.g. ``tree_selection``,
  ``build_32bit``) are aggregated into a single ``patchwork`` column
  showing the worst-case status; the detail view lists each check
  individually with coloured status indicators.

``_builtin_kernelci``
  Uses the kci-dev Python API to query builds, boots and tests for the
  latest recorded target commit of the series. Auto-enabled when
  :term:`b4.kernelci-git-url` or :term:`b4.kernelci-settings` is configured,
  or the repository has a saved result link. See :ref:`review_kernelci`.

.. _review_kernelci:

KernelCI results
~~~~~~~~~~~~~~~~

Install the optional dependency alongside the review TUI::

    python3 -m pip install 'b4[tui,kernelci]'

For a source checkout, use ``python3 -m pip install '.[tui,kernelci]'``.
Set the repository URL to exactly the URL indexed by KernelCI, for example::

    git config b4.kernelci-git-url https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git

Press ``c`` in the tracking list or review interface. The ``kernelci``
column shows the reported build, boot and test counts. Its detail view
includes the full commit ID, repository, branch and origin, with a link
to the source summary on the selected Dashboard API.

Linking existing results
^^^^^^^^^^^^^^^^^^^^^^^^

Tracking a lore thread records its emails, not the Git commit tested by
KernelCI. For a series already tested elsewhere, explicitly associate its
exact email revision with the tested repository, branch and full commit ID::

    b4 review kernelci-link https://lore.kernel.org/all/MESSAGE_ID/ \
        --git-url https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux-stable-rc.git \
        --branch linux-5.15.y --commit FULL_COMMIT_ID \
        --dashboard-api https://dashboard.kernelci.org/api
    b4 review tui

Run this in the enrolled repository after ``b4 review track``. Press ``c``
on that revision in the TUI. No review branch or local take is required.
This enables the KernelCI column automatically. The command verifies that
results exist before saving the link locally; reported failures are valid
results. It does not authenticate or submit jobs.

The link pins the selected Dashboard API and origin, repository, branch and
commit to that email revision. It does not follow newer email revisions or
a moving branch tip. If ``--dashboard-api`` or ``--origin`` is omitted, the
configured value is used. A later change of instance does not retarget an
existing link. To replace a link, run the command again with new coordinates.
To remove it::

    b4 review kernelci-link https://lore.kernel.org/all/MESSAGE_ID/ --remove

The details identify this as an association supplied by the user; b4 does
not verify that the commit contains exactly the emailed patches. A recorded
submission for this revision on the selected instance takes precedence
over an existing-results link.

For series without a locally recorded KernelCI submission or result link,
b4 uses the latest target-branch tip recorded when taking the series.
Every patch must have been taken, and each resulting commit must be an
ancestor of that tip. A series that has not been taken, an incomplete
series, or patches taken onto separate branches without a common recorded
tip produce a warning. b4 does not substitute the current ``HEAD`` or an
older tested take. The recorded commit must already have KernelCI results;
this check does not publish commits or submit test jobs.

If the remote branch name differs from the recorded local branch, set
:term:`b4.kernelci-git-branch`. To select another Dashboard instance::

    git config b4.kernelci-settings ~/.config/kci-dev/kci-dev.toml
    git config b4.kernelci-instance staging

The named instance must exist in that TOML file and configure its
``dashboard_api`` endpoint. These options belong in your own Git
configuration; they are not read from an in-tree ``.b4-config``.

Reported failures produce ``fail``. Missing categories, unknown or
unfinished statuses, unavailable services and missing dependencies produce
``warn``. ``pass`` means that all reported results passed and each of the
build, boot and test categories has results. This is a snapshot, not a
guarantee that every scheduled job has finished. Results describe the
whole target commit, which can contain other changes; a failure does not
establish that this series introduced a regression.

The check refreshes on every invocation, including after a change of
instance or a new take. Other checks retain their usual caching behavior.

For pull-request emails, :ref:`b4 pr --check-kernelci <pr_kernelci>` queries
the advertised tip directly, without review tracking or taking a series.

Requesting KernelCI tests
^^^^^^^^^^^^^^^^^^^^^^^^^

Press ``Ctrl-k`` in the tracking list or review interface to request tests
for the selected email revision. This works before taking the series or
creating a review branch. It uploads the original patches in order, without
the cover letter or locally added review trailers. Local rebases and edits
to the review branch are not included.

Configure your authenticated kci-dev instance::

    git config b4.kernelci-settings ~/.config/kci-dev/kci-dev.toml
    git config b4.kernelci-instance staging

The selected TOML section must contain ``api``, ``pipeline`` and ``token``.
These are the same settings used by ``kci-dev --instance staging patchset``.
The token must have permission to submit patchsets to that instance.
``dashboard_api`` is only required for Dashboard commit lookups.

Supply a successful checkout node with a source tarball from the same instance, created using
``kci-dev checkout`` for the base on which the patches should be applied.
Optional defaults for the dialog::

    git config b4.kernelci-checkout-node CHECKOUT_NODE_ID
    git config b4.kernelci-job-filter kbuild-gcc-14-x86-tinyconfig
    git config b4.kernelci-platform-filter qemu-x86_64

Select **Review request** to inspect the checkout. The confirmation shows
the destination instance, repository, branch, base commit and filters.
Press ``y`` to upload the patches through
``KernelCIClient.trigger_patchset()``. Cancelling before confirmation sends
no submission. Empty filters leave job or platform selection unrestricted.
KernelCI accepts at most 32 text patches, each no larger than 10 MiB;
incomplete revisions and binary patches are rejected locally.

The returned patchset and tree IDs are stored in b4's local data directory,
associated with the repository, service endpoints and revision's message
IDs. Tokens and patch contents are not stored in these receipts. Press
``c`` to refresh the submitted tree's job results, including before any
review branch exists. The detail view includes the patchset node ID.
Pending, missing or incomplete result lists produce a warning. These
results describe the patched tree; the unpatched base's Dashboard results
are not substituted.

An identical request is not submitted twice unless **Submit another run**
is selected in the dialog. If the connection fails after
submission starts, the outcome is marked unknown. Inspect the pipeline
before retrying, since the server may already have accepted the request.
Offline mode disables both submission and result refreshes.

.. versionadded:: v0.17

Writing an external check script
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

External check commands receive a single RFC 2822 email message on
stdin (one patch for per-patch commands, or the cover letter for
per-series commands) and must print a JSON array to stdout::

    [
      {
        "tool": "my-ci",
        "status": "pass",
        "summary": "Build succeeded",
        "url": "https://ci.example.com/builds/12345",
        "details": "Optional multi-line details"
      }
    ]

Each object in the array represents one check result:

============  ==========  ================================================
Field         Required    Description
============  ==========  ================================================
``tool``      yes         Column header name in the results matrix
``status``    yes         One of ``pass``, ``warn``, ``fail``
``summary``   no          One-line summary shown in the detail view
``url``       no          Link for the maintainer to open in a browser
``details``   no          Multi-line text for the scrollable detail view
============  ==========  ================================================

An empty array ``[]`` means the tool has nothing to report for this
message.

A non-zero exit code with no JSON output on stdout is treated as an
execution error and displayed as a failure in the results matrix.

A script can return multiple result objects to report results from
several tools in one invocation.

Environment variables
^^^^^^^^^^^^^^^^^^^^^

The following environment variables are set when an external check
command runs:

``B4_TRACKING_FILE``
  Path to a temporary JSON file containing the full tracking data for
  the series being checked. This includes revision info, patch
  metadata, take history, branch tips, and any other state recorded by
  b4. The file is removed after checks complete. Not set if the series
  has no tracking data (e.g. not yet checked out).

  Scripts can query this file with ``jq`` or parse it in Python to
  extract whatever context they need — for example, looking up branch
  tip commits for KernelCI queries::

      import json, os
      tracking = json.load(open(os.environ['B4_TRACKING_FILE']))
      tips = tracking.get('series', {}).get('branch-tips', [])
      for tip in tips:
          # tip has 'date', 'branch', 'sha'
          query_kernelci(tip['sha'], tip['branch'])

Example configuration
~~~~~~~~~~~~~~~~~~~~~

::

    [b4]
        # Built-in checkpatch (auto-detected, but can be set explicitly)
        review-perpatch-check-cmd = _builtin_checkpatch

        # Custom per-patch check
        review-perpatch-check-cmd = /path/to/my-perpatch-check.py

        # Per-series check (cover letter piped to stdin)
        review-series-check-cmd = /path/to/my-series-check.py

An example script demonstrating the JSON protocol is included in the
b4 source tree at ``misc/review-ci-example.py``. It produces random
pass/warn/fail results and can be used for testing and as a starting
point for your own check scripts.

Configuration
-------------
The following configuration options are specific to ``b4 review``. Set
them in your git config under the ``[b4]`` section.

See :ref:`review_settings` for the full reference.

Patchwork integration reuses the standard patchwork settings
(:term:`b4.pw-url`, :term:`b4.pw-project`, and :term:`b4.pw-key` or
:term:`b4.pw-user`). See :ref:`patchwork_settings` for details.

.. _review_agent_config:

Configuring the review agent
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
The ``a`` keybinding in the review interface invokes an external command
that can perform AI-assisted review of the current patch. To enable it,
set both :term:`b4.review-agent-command` and
:term:`b4.review-agent-prompt-path` in your git config. For example,
to use Claude Code with access to the repository::

    [b4]
      review-agent-command = claude --add-dir .git --allowedTools 'Bash(git:*) Bash(mkdir:*) Read Glob Grep Edit(.git/b4-review/**)' --
      review-agent-prompt-path = .git/agent-reviewer.md

``Edit(...)`` is deliberate and covers file creation too: Claude Code
matches path rules for every file-editing tool against the ``Edit`` rule,
so a ``Write(...)`` rule never matches anything and is reported as such
on startup. ``Bash(mkdir:*)`` is needed because the sample prompt creates
the per-revision directory before writing into it.

To use Gemini CLI instead::

    [b4]
      review-agent-command = gemini --sandbox --allowed-tools 'Bash(git:*) Read Glob Grep Write(.git/b4-review/**) Edit(.git/b4-review/**)'
      review-agent-prompt-path = .git/agent-reviewer.md

To use OpenAI Codex CLI::

    [b4]
      review-agent-command = codex --sandbox workspace-write --add-dir {review_dir}
      review-agent-prompt-path = .git/agent-reviewer.md

To use GitHub Copilot CLI::

    [b4]
      review-agent-command = copilot --autopilot --yolo
      review-agent-prompt-path = .git/agent-reviewer.md

.. note::

   Only **Claude Code** and **OpenAI Codex CLI** have been directly
   tested. The command-line examples for Gemini CLI and GitHub Copilot
   CLI are best-effort suggestions. If you get another tool working
   (or find corrections for the above), please send your findings to
   tools@kernel.org.

If you run ``b4 review`` from a linked worktree (``git worktree add``),
``.git`` in the worktree is a file, not a directory. b4 still finds a
prompt path that starts with ``.git/``, and it reads the agent's review
files from the common git directory. Your agent's sandbox settings are
passed to the agent as they are, though, so you need to adjust them:

- Rules such as ``--add-dir .git`` and ``Edit(.git/b4-review/**)`` do
  not cover the directory the agent must write to. Use the absolute
  path that ``git rev-parse --path-format=absolute --git-common-dir``
  prints instead of ``.git`` in those rules.
- A sandbox that only allows writes inside the working directory, such
  as ``codex --sandbox workspace-write``, blocks the common git
  directory, because it is outside the worktree. Allow it explicitly,
  for example with ``--add-dir`` and the same absolute path.

The repository config is shared by all worktrees, and an absolute path
there works in the main checkout and in every worktree.

The command is run from the repository top-level directory. The prompt
file should contain instructions telling the agent how to review patches
for your project. A sample prompt is included in
``misc/agent-reviewer.md`` in the b4 source tree — copy it into your
repository and adapt it to your project's coding standards and review
guidelines.

The command may use ``{review_dir}`` for the directory the agent writes
its review to, for example to give a sandboxed agent write access to it.
See :term:`b4.review-agent-command` for the details.

Batch agent reviews
~~~~~~~~~~~~~~~~~~~
Run the configured review agent on all eligible series in the current
repository with::

    b4 review batch agent

Batch runs use :term:`b4.review-agent-batch-command` when set, falling back
to :term:`b4.review-agent-command` otherwise. Configure a command that runs
without interaction and exits when the review is complete. The agent
gets no input: if it asks a question, it reads an empty answer. Both
commands use :term:`b4.review-agent-prompt-path`; the review interface's
``a`` keybinding continues to use :term:`b4.review-agent-command`.

The review output directory, ``{review_dir}``, is outside the worktree
the agent runs in, so a sandboxed agent needs write access to it. For
example::

    [b4]
      review-agent-batch-command = codex exec --sandbox workspace-write --add-dir {review_dir}

The placeholder also works inside an argument, such as
``--write-dir={review_dir}``. Other text is passed through unchanged; b4
does not add agent-specific options.

By default, the command selects review branches in the **Reviewing**
state that do not already have an agent review of the current revision
attached to the series or any patch. When you upgrade a series to a new
revision, b4 carries the reviews of unchanged patches over, but they do
not count: the new revision is selected again.

A series is left out while b4 knows of a newer revision that you have
not upgraded to yet, because the upgrade would drop most of the review.
Upgrade the series and it is selected by the next run.

b4 marks agent reviews when it imports them. Agent reviews imported by
an earlier b4 version have no such mark, so their series are selected
again.

To skip only series that already have a review from a particular agent,
use its stored reviewer name::

    b4 review batch agent --agent-name 'Review Agent'

The name must exactly match the reviewer's display name from
``identity.txt``, including case. Series reviewed by other agents remain
eligible. The configured batch agent command still runs;
``--agent-name`` only filters existing reviews and leaves the agent's
command and identity unchanged.

To list eligible branches without running the agent or changing the
repository, use::

    b4 review batch agent --dry-run

The agent does not run in your working tree. Each series is checked out
in a temporary worktree, ``b4-agent-worktree`` in the repository's
``.git`` directory, which is removed when the batch ends. Your checkout
and any uncommitted changes are left alone, so you can keep working while
the batch runs. Anything the agent changes in the worktree is discarded
before the next series is checked out.

If the batch is killed before it can clean up, the worktree stays, and
the last series it worked on still shows as checked out there. The next
batch run removes it. To remove it yourself, run
``git worktree remove --force .git/b4-agent-worktree``.

This is an ordinary linked worktree, so while a series is under review,
its branch shows as checked out. Git will not check it out anywhere else,
and b4 leaves it alone just as it does any other checked-out review
branch.

Changes made to the tracking data of a series while its review is
running, by ``b4 review cron`` or in the review interface, are kept. If
its patches change, the review is discarded and reported as a failure.
A review interface that has the series open when the review is stored
picks the review up the next time it saves.

A review branch that is checked out in one of the repository's worktrees,
including the one you start the batch from, cannot be checked out for the
agent and is reported as a failure. Only one batch can run in a
repository at a time.

Agent failures are reported and the batch continues with the remaining
series. The command exits with a nonzero status if any review fails.
The agent is asked to write a summary even when it finds no issues;
an invocation that produces no review data is reported as a failure and
remains eligible for a later run. The same goes for an agent that exits
with a nonzero status or is interrupted: the files it wrote may be only
a part of a review, so b4 removes them. Review files that a finished
agent left, for example from the review interface, are imported before
another agent is started. Any leftover review files
for that checkout are removed before a fresh agent run; if they cannot
be removed, that series is reported as a failure without starting the agent.

.. _customising_theme:

Customising the colour theme
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
The review TUI uses Textual's built-in theming system. Textual ships
with many themes — to browse them, press ``ctrl+p`` inside the TUI to
open the command palette, then select **Theme**. Once you find
one you like, make it permanent by setting the ``TEXTUAL_THEME``
environment variable::

    export TEXTUAL_THEME=monokai

A few examples worth trying::

    TEXTUAL_THEME=textual-dark b4 review tui
    TEXTUAL_THEME=dracula b4 review tui
    TEXTUAL_THEME=textual-ansi b4 review tui

The ``textual-ansi`` theme restricts rendering to the standard 16 ANSI
colours, which makes it suitable for terminals that do not support 256
or true-colour output. All UI elements — diff highlighting, reviewer
badges, CI indicators, and comment panels — adapt automatically to the
active theme.

Disabling colour entirely
~~~~~~~~~~~~~~~~~~~~~~~~~~
If you prefer no colour at all — for example, when piping output to a file
or when colours interfere with a screen reader — you can set the
``NO_COLOR`` environment variable (see `no-color.org <https://no-color.org>`_
for the broader convention)::

    NO_COLOR=1 b4 review tui

This tells Textual to strip all colour information from the rendered
output while keeping the layout intact.

Disabling scroll animations
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
By default, Textual animates page-up/page-down and other scroll
operations. To disable all animations::

    TEXTUAL_ANIMATIONS=none b4 review tui

Other accepted values are ``basic`` (reduced animations) and ``full``
(the default). To disable smooth scrolling specifically without
affecting other animations::

    TEXTUAL_SMOOTH_SCROLL=0 b4 review tui

Export either variable in your shell profile to make the change
permanent.
