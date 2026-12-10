send: sending in your work
==========================
B4 supports sending your series either via your own SMTP-compliant mail
server, or via a web submission endpoint.

Upsides of using your own mail server:

* it's part of decentralized infrastructure not dependent on a single
  point of failure
* it adds domain-level attestation to your messages via DKIM signatures
* it avoids the need to rewrite the From: headers in patches, which is
  required for email delivery that originates at a different domain

However, using your own mail server may not always be a valid option:

* your provider may not offer an SMTP-compliant endpoint for sending
  mail; for example it may only provide a webmail/exchange interface
* there may be limits on the number of messages you can send through
  your mail server in a short period of time, which makes it hard to
  send large patch series
* your company mail server may modify the message bodies by adding huge
  legal disclaimers to all outgoing mail

The web submission endpoint helps with such cases, plus offers several
other upsides:

* the endpoint writes all messages to a public-inbox feed and makes them
  immediately available for others to follow and query
* all patches are end-to-end attested with the developer signature
* messages are less likely to get lost or delayed by mail relays

.. note::

   Even if you opt to use the web submission endpoint, you still need a
   valid email account for participating in decentralized development --
   it's required for taking part in discussions and for sending and
   receiving code review feedback.

.. _web_endpoint:

Authenticating with the web submission endpoint
-----------------------------------------------
Before you start, you need to configure your attestation mechanism. If
you already have a PGP key configured for use with git, you can just use
that and skip the next section. If you don't already have a PGP key, you
can create a separate ed25519 key just for web submission purposes.

Creating a new ed25519 key
~~~~~~~~~~~~~~~~~~~~~~~~~~
.. note::

   Creating a new ed25519 key isn't required if you already have a PGP
   key configured with git using the ``user.signingKey`` git-config
   setting.

Installing b4 should have already pulled in the patatt patch attestation
library. You can use the command line tool to create your ed25519 key::

    $ patatt genkey
    Generating a new ed25519 keypair
    Wrote: /home/user/.local/share/patatt/private/20220915.key
    Wrote: /home/user/.local/share/patatt/public/20220915.pub
    Wrote: /home/user/.local/share/patatt/public/ed25519/example.org/alice.developer/20220915
    Add the following to your .git/config (or global ~/.gitconfig):
    ---
    [patatt]
        signingkey = ed25519:20220915
        selector = 20220915
    ---
    Next, communicate the contents of the following file to the
    repository keyring maintainers for inclusion into the project:
    /home/user/.local/share/patatt/public/20220915.pub

Copy the ``[patatt]`` section and add it to your ``~/.gitconfig`` or to
your ``.git/config`` in the repository that you want to enable for ``b4
send``.

Configuring the web endpoint
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Which web endpoint to use is going to be dependent on the project. For
the Linux kernel and associated tools (like Git, B4, patatt, etc), you
can use the kernel.org endpoint by adding the following to your
``~/.gitconfig``::

    [b4]
      send-endpoint-web = https://lkml.kernel.org/_b4_submit

.. note::

   You can only use the kernel.org endpoint for kernel.org-hosted
   projects. If there are no recognized mailing lists in the to/cc
   headers, the endpoint refuses to accept the submission.

After updating your git configuration file, you can request
authentication, as in the example below::

    $ b4 send --web-auth-new
    Will submit a new email authorization request to:
      Endpoint: https://lkml.kernel.org/_b4_submit
          Name: Alice Developer
      Identity: alice.developer@example.org
      Selector: 20220915
        Pubkey: ed25519:ABCDE1lNXHvHOTuHV+Cf1eK9SuRNZZYrQmcJ44IkE8Q=
    ---
    Press Enter to confirm or Ctrl-C to abort
    Submitting new auth request to https://lkml.kernel.org/_b4_submit
    ---
    Challenge generated and sent to alice.developer@example.org
    Once you receive it, run b4 send --web-auth-verify [challenge-string]

As the instructions say, you should receive a verification email to the
address you specified in your ``user.email``. Once you have received it,
run the verification command by copy-pasting the confirmation string
from the message::

    $ b4 send --web-auth-verify abcd9b34-2ecf-4d25-946a-0631c414227e
    Signing challenge
    Submitting verification to https://lkml.kernel.org/_b4_submit
    ---
    Challenge successfully verified for alice.developer@example.org
    You may now use this endpoint for submitting patches.

You should now be able to send patches via this web submission endpoint.

Changing your attestation key
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
If you change your attestation key without changing your email address (e.g.
switch from a ``patatt`` generated key to a PGP key or change your PGP keys),
your previous authorization will stop working. Trying to reauthorize will also
result in an error as changing the attestation key is `currently unsupported
<https://lore.kernel.org/tools/4608818.LvFx2qVVIh@radijator/T/#m9aa19999463864341ed8be929f470e5439513256>`_.
Instead, you can change the key selector to something other than ``default``
with the following setting::

    [patatt]
       selector = something

.. note::
   The selector can be anything besides default or any previously used selector.
   For example, you could use the creation date of your PGP key.

Using your own SMTP server
--------------------------
If there is a ``sendemail`` section in your git configuration, B4 tries
to use that by default instead of going via the web endpoint. At this
time, b4 only recognizes a subset of ``sendemail`` options supported by
git itself. The vast majority of servers should only need the following
settings::

    [sendemail]
       smtpServer = smtp.example.org
       smtpServerPort = 465
       smtpEncryption = ssl
       smtpUser = alice.developer@example.org
       smtpPass = [omitted]

When b4 connects to the server, it introduces itself with your
computer's hostname or IP address. Many servers record that name in
the ``Received:`` header, so it becomes public in the list archives.
To use a different name, set ``smtpDomain``, just like with
``git send-email``::

    [sendemail]
       smtpDomain = example.org

You can also set up ``msmtp`` or a similar tool and specify the
``sendmail``-compliant command via ``sendmailCmd``::

    [sendemail]
       sendmailCmd = msmtp

Just like with git itself, ``sendmailCmd`` takes precedence over
``smtpServer`` when both are set. For historical reasons, b4 also
accepts a path to the ``sendmail``-compliant binary as the value for
``smtpServer``.

To force B4 to use the web endpoint even when a ``sendemail`` option is
present, use the ``--use-web-endpoint`` switch.

Sending your patches
--------------------
Once your web endpoint or SMTP server is configured, you can start
sending your work.

.. note::

  At this time, the endpoint only accepts the series prepared with ``b4
  prep``, but future versions may support sending arbitrary patches
  generated with ``git format-patch``.

Passing pre-flight checks
~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: v0.14

B4 defines some pre-flight checks that should be passing, or the command
generates a warning:

- ``needs-editing``: there is an "EDITME" string in the patches
  generated, which usually indicates that the cover letter needs to be
  edited with ``b4 prep --edit-cover``
- ``needs-checking``: you need to run ``b4 prep --check`` to make sure
  that there are no common errors in your submission
- ``needs-checking-deps``: your series defines dependencies, and you
  need to run ``b4 prep --check-deps`` to verify that they are valid
  (see :doc:`prep`)
- ``needs-auto-to-cc``: you need to run ``b4 prep --auto-to-cc`` to
  populate the list of addresses that should receive your patch series
- ``misplaced-body``: one of your commits has an empty commit message
  body, but there is prose below the ``---`` cutline. This usually means
  the description was written into the cover letter (which, for a
  single-patch series, b4 folds below the cut) instead of the commit
  message itself, where ``git am`` would discard it
- ``base-not-in-tree``: the tree named in the ``base-tree:`` footer
  doesn't have your base commit, which usually means that you forgot to
  rebase a fix that you made on a local topic branch (see
  :ref:`prep_base_tree`). This check asks the remote when you send, and
  stays quiet when the remote doesn't answer.

If you find that some of these pre-flight checks aren't relevant to you,
you can either turn them all off, or only the ones that you don't like.
To do so, use the ``prep-pre-flight-checks`` configuration option, for
example::

    [b4]
    prep-pre-flight-checks = disable-all

or::

    [b4]
    prep-pre-flight-checks = disable-needs-auto-to-cc, disable-needs-checking

Projects can also ship this setting in their ``.b4-config`` file, so the
decision to disable certain pre-flight checks is shared with all
contributors via version control.

B4 automatically recognizes when your commits have changed and triggers
the pre-flight checks warning when it thinks that you should re-run
them.

Checking things over with ``-o``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Before you send things out, it's a good idea to verify that everything
is looking good by running the send command with ``-o somedir``, e.g.::

    b4 send -o /tmp/presend

This generates the messages and writes them out into the directory
provided, giving you a way to verify that everything is looking as it
should before sending.

Checking things over with ``--reflect``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
One final test you can do before you submit your series is to send
everything to yourself. This is especially useful when using the web
endpoint, because this allows you to see what the messages are going to
look like after being potentially post-processed on the remote end.

When ``--reflect`` is on:

* b4 still populates the To:/Cc: headers with all the addresses, because
  this allows to identify any encoding problems
* b4 **only sends the series to the address in the From: field**
* when using the web endpoint, the messages aren't added to the
  public-inbox feed
* your branch is **not** automatically rerolled to the next revision

Checking things over with ``--preview-to``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: v0.13

Sometimes you want to ask your friend, colleague, boss, or mentor to
give your submission a quick review. You can send them your series using
``--preview-to boss@example.com`` before you send things out to the
actual maintainers.

When ``--preview-to`` is on:

* b4 **only sends to the addresses you specify on the command line**
* your branch is **not** automatically rerolled to the next revision

(NB: the web submission endpoint can't currently be used with this
feature.)

What happens after you send
---------------------------
The following happens after you send your patches:

* b4 automatically creates a detached head containing the commits from
  your sent series and tags it with the contents of the cover letter;
  this creates a historical record of your submission, as well as adds a
  way to easily resend a previously sent series, should you decide to do
  so in the future
* b4 rerolls your series to the next version, so that a ``v1`` of the
  series becomes ``v2``, etc
* b4 automatically edits the cover letter to add changelog entries
  containing a pre-populated link to the just-sent series

Resuming an interrupted SMTP submission
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: v0.17

When SMTP connection setup fails, or the server explicitly rejects a
message or some recipients, interactive submissions
offer ``Retry sending to the remaining recipients now? [y/N]``. Answering
``y`` reconnects and continues using the saved messages and recipient
progress. Enter, ``n``, EOF or Ctrl-C stops and preserves that progress.
No retry prompt is shown with ``--no-interactive`` or non-terminal input,
or when the delivery outcome is uncertain.

To continue a stopped SMTP submission later (for example, after a sending
quota resets), run from the same branch::

    b4 send --resume

B4 saves the complete, signed messages before submitting any of them and
records which recipients the SMTP server accepted. Resume sends only to
the remaining recipients. Message-IDs, dates, subjects, threading,
signatures, and To:/Cc: headers stay unchanged, including when only some
recipients of a message still need a copy. No ``RESEND`` prefix is added.

A recipient that the server refuses only for now (a 4xx reply) stays
pending, and the rest of the series still goes out. A recipient that the
server refuses for good (a 5xx reply) while others accept the message is
not tried again. B4 names such addresses in a warning and finishes the
submission without them, because everyone else already has the series.

An ordinary ``b4 send`` refuses to start another submission while one is
unfinished. The exception is a submission that reached nobody, for
example because the connection or the login failed: you can fix the
problem and either resume it or run ``b4 send`` again, which replaces the
saved messages with newly generated ones. Resume uses the saved messages even if the commits, cover
letter or configured sender have changed. SMTP server settings and
credentials may change; delivery still uses the original saved envelope
sender and recipients. Recipient and signing options are not accepted with
``--resume``. Explicit ``email-exclude`` restrictions still apply: b4
refuses to resume while a pending message has a recipient that matches
one of them. A blind copy can still be delivered if the original Bcc
overrode that exclusion. A new matching exclusion still blocks resume.

To inspect the pending messages without sending anything, use::

    b4 send --resume -o /tmp/pending

The saved state lives under ``.git/b4-send/`` (the common Git directory
for linked worktrees), not in b4's expiring cache. It includes the signed
messages and recipient lists, including Bcc addresses, but no SMTP
credentials. B4 removes the saved messages as soon as delivery and
bookkeeping are complete. Until then, do not delete them yourself. It is
local state, not part of the commits or something transferred by
``git push``.

After the server has answered for all recipients, b4 creates the sent tag
and rerolls the series normally if the branch and cover/tracking still match
the saved submission. Otherwise delivery finishes, but b4 leaves the
changed branch alone. Restore the original branch state and run
``b4 send --resume`` to finish the bookkeeping without sending again.
The same command recovers an interruption between delivery and completing
those steps. SMTP acceptance is not a guarantee of final delivery; check
for later bounces as usual.

Uncertain delivery
^^^^^^^^^^^^^^^^^^

A lost connection or interrupted process may leave b4 unable to tell
whether the server accepted the current message. Resume then stops rather
than risk duplicate delivery. The error identifies the affected
Message-ID. Check the server's records or the recipients before recording
the outcome::

    b4 send --resume --resolve-uncertain=sent
    b4 send --resume --resolve-uncertain=unsent

Use ``sent`` only when all recipients in that interrupted transaction
were accepted, or ``unsent`` when none were. These options affect only
that transaction, require confirmation, and continue the remaining
submission. Do not guess: a mailing-list archive alone does not establish
delivery to every directly copied recipient. A partial or still-unknown
outcome needs further reconciliation before either option is safe.

Resume applies to regular, b4-prepared SMTP submissions started with this
version. Web submissions, local sendmail commands, previews, reflections,
and ``--resend`` retain their existing behavior. Failures from older b4
versions cannot be resumed because no delivery state was saved.

Resending your series
~~~~~~~~~~~~~~~~~~~~~
If you need to resend a complete series because nobody paid attention
to it the first time, it's easy to do this with
``--resend vN``. B4 automatically generates the series from the tagged
historical version created during the previous sending attempt and sends
it out.

Command line flags
------------------
``-d, --dry-run``
  Don't send any mail, just output the raw pre-rendered messages.
  Normally, this is a wall of text, so you'd want to use ``-o`` instead.

``-o OUTPUT_DIR, --output-dir OUTPUT_DIR``
  Prepares everything for sending, but writes out the messages into the
  folder specified instead. This is usually a good last step before
  actually sending things out and lets you verify that all patches are
  looking good and all recipients are correctly set. From the second
  revision on, the file names start with the revision
  (``v2-0001-...``), so you can keep several revisions in the same
  directory.

``--preview-to``
  Sometimes it's useful to send your series for a pre-review to a
  colleague, mentor, boss, etc. Using this option sends out the prepared
  patches to the addresses specified on the command line, but doesn't
  reroll your series, allowing you to send the actual submission at some
  later point.

  .. versionadded:: v0.13

``--reflect``
  Prepares everything for sending, but only emails yourself (the address
  in the ``From:`` header). Useful as a last step to make sure that
  everything is looking good, and especially useful when using the web
  endpoint, because it may rewrite your From: header for DMARC reasons.

  .. versionadded:: v0.11

``--no-trailer-to-cc``
  Tells b4 not to add any addresses found in the cover or patch trailers
  to To: or Cc:. This is usually handy for testing purposes, in case you
  want to send a set of patches to a test address (also see
  ``--reflect``).

``--to``
  Additional email addresses to include into the To: header. Separate
  multiple entries with a comma. You can also set this in the
  configuration file using the :term:`b4.send-series-to` option (see
  :ref:`contributor_settings`).

``--cc``
  Additional email addresses to include into the Cc: header. Separate
  multiple entries with a comma. You can also set this in the
  configuration file using the :term:`b4.send-series-cc` option (see
  :ref:`contributor_settings`).

``--bcc``
  Additional email addresses to include into the Bcc: list. Recipients
  in this list will always receive the series regardless of any
  exclusion filters (such as the ``--not-me-too`` flag or the
  :term:`b4.email-exclude` configuration setting). Separate multiple
  entries with a comma. You can also set this in the configuration
  file using the :term:`b4.send-series-bcc` option (see
  :ref:`contributor_settings`).

``--not-me-too``
  Removes your own email address from the To: or Cc: recipients. This can be set in
  the configuration using the :term:`b4.send-me-too`, setting to ``no``.
  (see :ref:`contributor_settings`).

``--no-sign``
  Don't sign your patches with your configured attestation mechanism.
  Note, that sending via the web submission endpoint requires
  cryptographic signatures at all times, so this is only a valid option
  to use with ``-o`` or when using your own SMTP server. This can be set
  in the configuration using the :term:`b4.send-no-patatt-sign` (see
  :ref:`contributor_settings`).

``--resend V``
  Resend the specified previously sent version.

``--resume``
  Continue an interrupted SMTP submission using its saved messages and
  pending recipients. May be combined with ``--dry-run`` or ``-o`` to
  inspect the saved messages without sending.

``--resolve-uncertain {sent,unsent}``
  With ``--resume``, record the verified outcome of the single uncertain
  SMTP transaction before continuing. See the cautions above.
