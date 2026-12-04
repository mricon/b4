Configuration options
=====================
B4 doesn't have a separate configuration file but uses
`git-config <https://git-scm.com/docs/git-config#_configuration_file>`__ to
retrieve a set of b4-specific settings. This means that you can have three
levels of b4 configuration:

- system-wide, in ``/etc/gitconfig``
- per-user, in ``$HOME/.gitconfig``
- per-repo, in ``somerepo/.git/config``

Since the purpose of b4 is to work with git repositories, this allows
the usual fall-through configuration, with local settings specified in
``.git/config`` overriding the global defaults.

You can also use the command-line switch ``-c/--config`` to override
specific options, for example::

    b4 --config b4.midmask=https://some.host/%s

.. _config_file_paths:

File paths
~~~~~~~~~~
Options that point at a file, such as templates, accept an absolute
path, a path starting with ``~``, or a relative path. A relative path is
taken from the top of the work tree, so it works from any directory
inside the repository. A relative path that starts with ``.git/`` is
taken from the common git directory (``git rev-parse --git-common-dir``)
instead. This way the same setting also works from linked worktrees,
where ``.git`` is a file and not a directory. Outside a repository, a
relative path is taken from the current directory.

Per-project defaults
~~~~~~~~~~~~~~~~~~~~
A project may ship their own b4 configuration file with some defaults,
located at the top-level of the git tree. If you're not sure where a
configuration option is coming from, see if there is a ``.b4-config``
file in the repository you're currently using.

Because a ``.b4-config`` file travels with the repository and may come
from a source you don't fully trust, b4 does **not** honor every setting
found there. Anything that could make b4 silently run a command on your
machine or redirect your outgoing email is ignored -- for example the
mail transport settings (``sendmail`` and any ``smtp*`` option), the
message-id command (``custom-msgid-cmd``), the pre-rewrite hook
(``prep-pre-rewrite-hook``), and the check commands b4 runs against
patches you received from others (``am-*-check-cmd`` and
``review-*-check-cmd``). The review check commands are excluded because
``b4 review`` applies the series under review into your working tree, so
its ``.b4-config`` -- and any command it names -- would otherwise be
under the control of whoever sent the series.

Only the settings below are accepted from ``.b4-config``; every other
configuration source (such as ``~/.gitconfig`` and ``.git/config``) is
unrestricted:

- ``prep-*-check-cmd`` -- the check commands run by ``b4 prep --check``
  on the series you are preparing yourself
- ``prep-pre-flight-checks`` -- which pre-flight checks are enabled
- ``send-*`` -- recipient and addressing options, such as
  ``send-series-to``, ``send-series-cc``, ``send-auto-to-cmd`` and
  ``send-auto-cc-cmd``
- ``*mask`` -- URL templates such as ``midmask`` and ``linkmask``
- ``*template*`` -- message templates
- ``trailer*`` -- trailer-handling options
- ``pw-*`` -- Patchwork integration options

The ``prep`` check and recipient-discovery commands are allowed because
they only run when you explicitly invoke a check or ``--auto-to-cc`` on a
series you are preparing yourself -- never on content you received from
someone else.

Configuration options
---------------------
All settings are under the ``b4`` section. For example, to set the
:term:`b4.midmask` option, add the following section to the relevant git
config file::

    [b4]
      midmask = https://some.host/%s

Core options
~~~~~~~~~~~~
These options control many of the core features of b4.

.. glossary::
   :sorted:

   :term:`b4.cache-expire`
     B4 caches retrieved threads for 10 minutes. This option allows
     tweaking the time that the cache remains valid. Many commands also
     allow a ``--no-cache`` flag to force b4 to perform remote lookups.

     Default: ``10``

   :term:`b4.linkmask`
     B4 uses this setting to construct the URL in the ``Link:`` trailers.
     If you want a shorter option, you can also use
     ``https://msgid.link/%s``, which is an alias for lore.kernel.org.

     Default: ``https://patch.msgid.link/%s``

   :term:`b4.linktrailermask`
     Overrides the format of the ``Link:`` trailer, in case you want to
     call it something other than "Link". For example, some projects
     use "Message-ID" trailers instead::

         linktrailermask = Message-ID: <%s>

     The ``%s`` is the placeholder for the message-id.

     Default: ``Link: https://patch.msgid.link/%s``

     .. versionadded:: v0.13

     .. versionchanged:: v0.14
        You can now pass the ``-i`` command-line switch instead of ``-l`` to
        automatically insert the ``Message-ID`` trailer.

   :term:`b4.listid-preference`
     Sometimes messages with the same message-id can have different
     contents, because some servers modify message bodies to inject list
     subscription information. B4 attempts to de-duplicate the results
     using the ``List-Id`` header. You may use this parameter to specify
     the order of preference, using comma-separated strings with shell-style
     wildcard globbing.

     Default: ``*.feeds.kernel.org, *.linux.dev,*.kernel.org,*``

   :term:`b4.midmask`
     Specifies the server from where to retrieve the messages specified by
     their message-id.

     This can also be a partial mirror, such as one running on your own
     machine. See :ref:`partial_mirror_settings`.

     Default: ``https://lore.kernel.org/all/%s``

   :term:`b4.save-maildirs`
     The "mbox" file format is actually several incompatible standards,
     such as "mboxo" vs. "mboxrd". Setting this option can avoid potential
     problems by saving retrieved threads as Maildirs.

     Default: ``no``

   :term:`b4.searchmask`
     .. deprecated:: v0.16
        This setting is no longer used and is ignored if set. Searches now go
        to the configured public-inbox server directly, together with
        automatic failover to any of its mirrors, so there is no longer a
        single URL template that b4 can fill in. Point b4 at a different
        server with :term:`b4.midmask` instead, and see
        :ref:`lore_settings` for the mirror list.

   :term:`b4.trailer-order`
     This lets you control the order of trailers that get added to your own
     custody section of the commit message. By default, b4 applies these
     trailers in the order received. However, if you want to list trailers
     in a specific order, you can try something like::

         trailer-order = link*,fixes*,acked*,reviewed*,tested*,*

     The "chain of custody" is an important concept in patch-based code
     review process. Each "Signed-off-by" trailer indicates where the
     custody section of previous reviewer ends and the new one starts. Your
     own custody section is always between the previous-to-last
     "Signed-off-by" trailer, if any, and the bottom of the trailer
     section. For example::

         Fixes: abcde (Commit info)
         Suggested-by: Alex Reporter <alex.reporter@example.com>
         Signed-off-by: Betty Developer <betty.developer@example.com>
         Acked-by: Chandra Acker <chandra.acker@example.com>
         Reviewed-by: Debby Reviewer <debby.reviewer@example.com>
         Signed-off-by: Ezri Submaintainer <ezri.submaintainer@example.com>
         Link: https://msgid.link/some@thing.foo
         Tested-by: Finn Tester <finn.tester@example.com>
         Signed-off-by: Your Name <your.name@example.com>

     Your custody section is beneath "Ezri Submaintainer," so the only
     trailers considered for reordering are "Link" and "Tested-by". Your
     own Signed-off-by trailer is always at the bottom of your own custody
     section.

     Default: ``*``

   :term:`b4.trailers-ignore-from`
     A comma-separated list of addresses that b4 should always ignore
     when applying follow-up trailers. This is useful when dealing with
     reports generated by some automated bots. For example::

         trailers-ignore-from = lkp@intel.com, someotherbot@example.org

     Default: ``None``

.. _lore_settings:

Server failover settings
~~~~~~~~~~~~~~~~~~~~~~~~
B4 uses the `liblore <https://git.kernel.org/pub/scm/utils/liblore/liblore.git>`_
library for all access to public-inbox servers.  Liblore reads its own
settings from the ``[lore]`` section of git config (not ``[b4]``).  These
settings are shared by all tools that use liblore, so configuring them
once benefits b4 and any other liblore-based applications.

The ``[lore]`` section is a shorthand for lore.kernel.org.  To configure
any server, including lore.kernel.org, use a ``[liblore "<origin>"]``
section, where ``<origin>`` is the scheme and host of the server (with
the port, if it has one).  For a server that has such a section, liblore
reads only that section and ignores ``[lore]``.  For example, with
:term:`b4.midmask` set to ``http://localhost:11043/lore/all/%s``, the
settings for that server go here::

    [liblore "http://localhost:11043"]
        requesttimeout = 2,30

All the keys below work in both kinds of section.

When one or more fallback origins are configured, liblore automatically
retries a request on the next origin whenever a connection error,
timeout, or HTTP 5xx response occurs.  HTTP 4xx errors are **not**
retried, since they indicate a missing resource rather than a server
problem.  Cache keys always use the canonical URL regardless of which
mirror actually served the response.

Example ``~/.gitconfig``::

    [lore]
        fallback = https://tor.lore.kernel.org
        fallback = https://sea.lore.kernel.org
        autoprobe = true
        useragentplus = 550e8400-e29b-41d4-a716-446655440000

.. glossary::
   :sorted:

   :term:`lore.fallback`
     Origin URL prefix (``scheme://host``) of a mirror to try when the
     primary server is unreachable or returns a server error.  This
     option can be specified multiple times; mirrors are tried in the
     order listed before falling back to the canonical server.  Only
     the origin (scheme and host) is used — the path from the primary
     URL is preserved automatically.

     Example::

         [lore]
             fallback = https://tor.lore.kernel.org
             fallback = http://mymirror.local

     Default: ``None``

     .. versionadded:: v0.16

   :term:`lore.autoprobe`
     When set to ``true``, b4 probes all configured origins on the
     first HTTP request and reorders them by response latency, putting
     the fastest mirror first.  Probe results are cached to disk for
     :term:`lore.probettl` seconds so that subsequent runs are fast.
     Probing only makes sense when at least one :term:`lore.fallback`
     is configured.

     Default: ``false``

     .. versionadded:: v0.16

   :term:`lore.probetimeout`
     Per-origin timeout in seconds for latency probes.  Origins that
     do not respond within this time are treated as unreachable and
     moved to the end of the list.

     Default: ``5.0``

     .. versionadded:: v0.16

   :term:`lore.probettl`
     How long probe results stay valid, in seconds.  After this time
     the cached results expire and the next request that triggers a
     probe performs a fresh measurement.

     Default: ``3600``

     .. versionadded:: v0.16

   :term:`lore.requesttimeout`
     Per-request HTTP timeout in seconds.  Accepts a single float
     (applied to both the connect and read phase) or a
     ``connect,read`` pair for separate timeouts.  Lower the read
     value if you want faster failover to a mirror on slow connections;
     raise it if your network is consistently slow but eventually
     succeeds.  Set to ``0`` to disable the timeout entirely (not
     recommended — a stalled connection will hang indefinitely).

     Example::

         [lore]
             requesttimeout = 5,60

     Default: ``5.0,30.0`` (5 s connect, 30 s read)

     .. versionadded:: v0.16

   :term:`lore.useragentplus`
     A unique identifier appended to the ``User-Agent`` header as
     ``b4/version+IDENTIFIER``.  This allows server operators to
     identify and prioritize known installations.  Typically a UUID.

     Example::

         [lore]
             useragentplus = 550e8400-e29b-41d4-a716-446655440000

     Default: ``None``

     .. versionadded:: v0.16

.. _partial_mirror_settings:

Using a partial mirror
~~~~~~~~~~~~~~~~~~~~~~
A *partial mirror* has only some of an archive, for example a local
mirror of the lists you follow.  It is fast on a slow connection, and it
keeps working when lore.kernel.org is down.  But it doesn't have every
message, so "not found" from it doesn't mean that the message doesn't
exist.

A partial mirror says that it is partial, and names the full archive it
mirrors (its *upstream* archive), in the headers of its answers.  B4
reads them through liblore, so there is nothing to set up besides
:term:`b4.midmask`::

    [b4]
        midmask = http://localhost:11043/lore/all/%s

B4 then works like this:

- **The mirror answers first.**  When it doesn't have a thread, b4 gets
  the thread from the upstream archive and tells you::

      Fetched from lore.kernel.org instead of localhost

- **Searches stay on the mirror.**  B4 asks the upstream archive only
  when the mirror finds nothing.  This keeps searches fast, but a search
  can miss messages that the mirror doesn't have.  Set
  :term:`liblore.<origin>.partialsearch` to ``upstream`` if you want
  every hit.
- **Outages.**  When the mirror can't be reached, the upstream archive
  answers.  When the upstream archive can't be reached, b4 doesn't try it
  again for :term:`liblore.<origin>.upstreamholdoff` seconds, so you
  don't wait for a timeout on every message.  If the mirror doesn't have
  a thread and the upstream archive can't be reached, b4 says so, and
  names both servers.
- **Remembered.**  B4 remembers the upstream archive in its cache, so
  this still works the next time, even when the mirror is stopped.
- **Pasted URLs.**  When you give b4 a URL, such as
  ``https://lore.kernel.org/linux-doc/<msgid>``, b4 asks the mirror (and
  its upstream archive) first, too.  B4 asks the server in the URL only
  when they don't have the thread, and only if it hasn't asked that
  server already.  All servers under lore.kernel.org count as one
  archive here.  When the thread is found on the server in the URL, b4
  uses that server for the rest of the command.

Servers that don't send these headers, lore.kernel.org included, work
the same as before.

The settings below go in the section of the **mirror**, not in
``[lore]``.  For example::

    [liblore "http://localhost:11043"]
        partialsearch = upstream
        upstreamholdoff = 60

The upstream archive uses the settings of its own section.  For
lore.kernel.org, that is ``[lore]`` (or
``[liblore "https://lore.kernel.org"]``), so your fallback mirrors in
:ref:`lore_settings` still work when b4 goes upstream.

A value that liblore doesn't understand is ignored, and the default is
used instead.  The exception is :term:`liblore.<origin>.allowupstream`:
a bad value there stops b4, with a message that names the setting and
the section to fix.

.. glossary::
   :sorted:

   :term:`liblore.<origin>.followupstream`
     When ``true``, b4 follows a partial mirror to its upstream archive.
     Set it to ``false`` to use only the mirror, as if it had everything.

     Default: ``true``

     .. versionadded:: v0.17

   :term:`liblore.<origin>.partialsearch`
     Where a search goes first: ``local`` asks the mirror, and asks the
     upstream archive only when the mirror finds nothing.  ``upstream``
     asks the upstream archive first, which finds every hit but is
     slower.  If the upstream archive can't be reached, the mirror
     answers, and liblore warns that the results may be incomplete.

     Default: ``local``

     .. versionadded:: v0.17

   :term:`liblore.<origin>.upstreamholdoff`
     After the upstream archive can't be reached, how many seconds to
     wait before b4 tries it again.  Set it to ``0`` to try it every
     time.

     Default: ``300``

     .. versionadded:: v0.17

   :term:`liblore.<origin>.allowupstream`
     An origin (``scheme://host``) to trust as an upstream archive.  A
     mirror can name any server as its upstream, and b4 would send your
     queries there, so only ``https://lore.kernel.org`` is trusted by
     default.  B4 ignores an upstream that isn't trusted, and warns once.
     This option can be specified multiple times.

     Example::

         [liblore "http://localhost:11043"]
             allowupstream = https://lore.example.org

     Default: ``None`` (only ``https://lore.kernel.org`` is trusted)

     .. versionadded:: v0.17

.. _shazam_settings:

``am`` and ``shazam`` settings
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
These settings control ``b4 am`` and ``b4 shazam`` behavior.

.. glossary::
   :sorted:

   :term:`b4.am-perpatch-check-cmd`
     The command to use when running ``--check``. The command is run once for each
     patch to check. The patch file to check is piped through stdin. If this
     config is defined multiple times, all commands will be run. If this config is
     not defined and b4 finds ``scripts/checkpatch.pl`` at the top of your git
     tree, it uses the command shown below by default.

     Default: ``./scripts/checkpatch.pl -q --terse --no-summary --mailback``

     .. versionadded:: v0.14

   :term:`b4.shazam-am-flags`
     Additional flags to pass to ``git am`` when applying patches.

     Default: ``None``

   :term:`b4.shazam-merge-flags`
     Additional flags to pass to ``git merge`` when performing a merge with
     ``b4 shazam -M``.

     Default: ``--signoff``

   :term:`b4.shazam-merge-template`
     Path to a template to use when creating a merge commit (see
     :ref:`config_file_paths`). Take the following as example content for
     this file:

     .. literalinclude:: ../src/b4/templates/shazam-merge-template.example

     Default: ``None``

.. _attestation_settings:

Attestation settings
~~~~~~~~~~~~~~~~~~~~

.. glossary::
   :sorted:

   :term:`b4.attestation-check-dkim`
     Controls whether to perform DKIM attestation checks.

     Each DKIM check looks up the signing key in DNS. b4 keeps each
     answer for as long as its DNS record allows (its TTL). So b4 asks
     DNS for a key once, not once for every patch that the key signed.

     When a signature passes, b4 remembers that in
     ``~/.local/share/b4/dkim-verified.sqlite3`` and does not check
     that message again. A signature that passed can fail later even
     though the message did not change: some senders (Gmail, for
     example) sign with an expiry time only a few days ahead, and
     domains remove old keys from DNS. b4 remembers the pass only for
     the exact message bytes, so a changed copy is checked again.
     Failures are never remembered. A message that passed before also
     shows its pass when b4 runs without network access.

     .. versionchanged:: v0.17
        b4 remembers passing DKIM signatures.

     Default: ``yes``

   :term:`b4.attestation-dns-resolvers`
     You can specify your own DNS servers if you are on a company network
     and your OS-provided resolvers aren't able to perform domain key
     lookups. For example, to use Google DNS servers::

         attestation-dns-resolvers = 8.8.8.8, 8.8.4.4

     Default: ``None``

     .. versionadded:: v0.14

   :term:`b4.attestation-gnupghome`
     Sets ``GNUPGHOME`` before running PGP attestation checks that rely on
     GnuPG.

     Default: ``None``

   :term:`b4.attestation-policy`
     B4 supports domain-level and end-to-end attestation of patches using
     the `patatt`_ library. There are four different operation modes:

     * ``off``: don't bother checking attestation at all
     * ``softfail``: print green marks when attestation is passing and
       red marks when it's failing
     * ``hardfail``: exit with an error when any attestation checks fail

     Default: ``softfail``

   :term:`b4.attestation-tofu`
     Check patatt ed25519 signatures with the key they carry when your
     keyring has no key for the sender, and warn when that key changes
     (trust on first use). See :doc:`maintainer/kr`.

     Keys are stored in ``~/.local/share/b4/tofu.sqlite3``. This file
     is not a cache: deleting it loses all trust history.

     Has no effect when :term:`b4.attestation-policy` is ``off``.

     .. versionadded:: v0.17

     Default: ``yes``

   :term:`b4.attestation-staleness-days`
     Ignore attestation signatures that are more than this many days
     old. This helps avoid a class of attacks when someone re-sends old
     patches that contain known security bugs.

     Default: ``30``

   :term:`b4.gpgbin`
     Full path to a different binary to use for ``gpg``. B4 also checks the
     ``gpg.program`` setting, and uses that value, if found.

     Default: ``None``

   :term:`b4.keyringsrc`
     See `patatt`_ for details on how to configure keyrings. For example,
     you can clone the kernel.org pgp keys repository and use it for
     attestation::

         git clone https://git.kernel.org/pub/scm/docs/kernel/pgpkeys.git

     Then set the following in your ``~/.gitconfig``::

         [b4]
           keyringsrc = ~/path/to/pgpkeys/.keyring

     b4 remembers developer signature results in
     ``~/.local/share/b4/patatt-checked.sqlite3`` for up to 24 hours,
     so a revoked key stops showing a pass within a day. "No key"
     results are not remembered, so a key you add is used right away.

     Keys in your keyring always win over keys trusted on first use
     (see :term:`b4.attestation-tofu`).

     .. versionchanged:: v0.17
        b4 remembers developer signature checks for up to 24 hours.

     Default: ``None``

.. _ty_settings:

``ty`` settings
~~~~~~~~~~~~~~~

.. glossary::
   :sorted:

   :term:`b4.email-exclude`
     A list of addresses to always exclude from the message recipients.
     Expects a comma-separated list with shell-style globbing. E.g.::

         email-exclude = *@codeaurora.org, *@obsolete.example.com

     Default: ``None``

   :term:`b4.sendemail-identity`
     The ``sendemail`` identity to use when sending mail directly with b4.
     This setting applies to ``b4 send`` and ``b4 ty``. See `man
     git-send-email <https://git-scm.com/docs/git-send-email>`__ for info about
     sendemail identities.

     Default: ``None``

   :term:`b4.smtp-timeout`
     How long to wait, in seconds, on an SMTP server that has stopped
     responding. This applies both to opening the connection and to
     waiting for replies once it is open.

     Python's ``smtplib`` waits forever by default, which makes a dead or
     firewalled mail server look like a hung b4. The default here matches
     what ``git send-email`` effectively uses, since Perl's ``Net::SMTP``
     applies a 120-second timeout of its own when git does not ask for one.

     Set it to ``0`` to wait forever.

     Default: ``120``

     .. versionadded:: v0.16.1

   :term:`b4.thanks-am-template`
     Paths to the templates to use when generating thank-you messages
     for contributors (see :ref:`config_file_paths`). Take the following
     as example content for this file:

     .. literalinclude:: ../src/b4/templates/thanks-am-template.example

     Default: ``None``

   :term:`b4.thanks-check-repo`
     The git URL of the public repository that queued thank-you messages
     are checked against before delivery. When processing the queue, b4
     runs ``git ls-remote`` against this repository and only delivers a
     thank-you once its commit is reachable from one of the advertised
     branches. For example::

         thanks-check-repo = https://git.kernel.org/pub/scm/linux/kernel/git/username/tree.git

     If not set, b4 uses the URL of the remote that the target branch
     tracks — the same remote the "Applied to" line in the thank-you
     message refers to, so having the commit reachable there is what
     qualifies as pushed. As a last resort, b4 attempts to derive the
     repository URL from the :term:`b4.thanks-commit-url-mask` value,
     which works for git.kernel.org short URLs and for cgit-, github-
     and gitlab-style commit URLs.

     For git.kernel.org, github.com and gitlab.com, b4 also uses this
     repository to build commit links, see
     :term:`b4.thanks-commit-url-mask`.

     If you push to multiple trees from the same repository, you can
     set this per-remote instead, which takes precedence over
     everything else::

         [remote "spi"]
             b4-check-repo = https://git.kernel.org/pub/scm/linux/kernel/git/username/spi.git

     See :ref:`queuing thanks <thanks_queue>` for details.

     Default: ``None``

   :term:`b4.thanks-commit-url-mask`
     Used when creating summaries for ``b4 ty`` and the review TUI
     thank-you flow, to link each commit. Can be a value like::

         thanks-commit-url-mask = https://git.kernel.org/username/tree/c/%.12s

     If you push to multiple trees from the same repository, you can
     set the mask per-remote instead, which takes precedence::

         [remote "spi"]
             b4-commit-url-mask = https://git.kernel.org/username/spi/c/%.12s

     If neither is set, b4 builds the mask itself from the repository
     that queued thanks are checked against (see
     :term:`b4.thanks-check-repo`), when that repository is on one of
     these hosts:

     - git.kernel.org: short URLs for trees under
       ``pub/scm/linux/kernel/git/``, and cgit commit URLs for all
       other trees
     - github.com
     - gitlab.com

     b4 understands https, git and ssh URLs for these hosts, including
     ``git@gitolite.kernel.org:...`` push URLs. So if the branch you
     apply to tracks a remote on one of these hosts, you usually do not
     need to set anything. For other hosts, b4 uses plain commit hashes.

     To turn commit links off and always use plain commit hashes, set
     the mask to an empty value, globally or per-remote::

         thanks-commit-url-mask =

     When b4 has a commit link, the review TUI's thank-you preview
     offers a **Queue** option that stores the message for delayed
     delivery. Queued messages are held until their commit is verified
     published, so you can push your commits before the thank-you is
     sent. See :ref:`queuing thanks <thanks_queue>` for details.

     .. note::

        See this page for more info on convenient git.kernel.org short URLs:
        https://korg.docs.kernel.org/git-url-shorteners.html

     .. versionchanged:: v0.17
        b4 builds commit links for git.kernel.org, github.com and
        gitlab.com repositories without any configuration.

     Default: ``None``

   :term:`b4.thanks-from-email`
     The email to use in the ``From:`` header when sending thank-you notes.
     By default, b4 uses ``user.email``. For example::

         thanks-from-email = thanks-bot@example.com

     Default: ``None``

     .. versionadded:: v0.13

   :term:`b4.thanks-from-name`
     The name to use in the ``From:`` header when sending thank-you notes.
     By default, b4 uses ``user.name``. For example::

         thanks-from-name = Project Foo Thanks Bot

     Default: ``None``

     .. versionadded:: v0.13

   :term:`b4.thanks-pr-template`
     Paths to the templates to use when generating thank-you messages
     for contributors (see :ref:`config_file_paths`). Take the following
     as example content for this file:

     .. literalinclude:: ../src/b4/templates/thanks-pr-template.example

     Default: ``None``

   :term:`b4.thanks-record`
     Whether ``b4 am``, ``b4 shazam``, and ``b4 pr`` record information
     about applied or fetched series and pull requests so that ``b4 ty``
     can later generate thank-you messages for them. Can be overridden per
     invocation with ``--thanks-record`` or ``--no-thanks-record``. Does
     not affect :term:`b4.pw-review-state` updates.

     Default: ``yes``

     .. versionadded:: v0.17

   :term:`b4.thanks-treename`
     Name of the tree to use in the thank-you templates.

     Default: ``None``

   :term:`b4.ty-me-too`
     Controls if you get your own copy of thank-you notes, both from
     ``b4 ty`` and from ``b4 review``:

     ``yes``
       Add your address to the Cc if you are not a recipient already, so
       you have a copy of what you applied in your own inbox. This is the
       same as always passing ``b4 ty --me-too``.
     ``no``
       Do not add your address, but keep it if the original message
       already included you.
     ``never``
       Remove your address from the To and Cc.

     Default: ``never``

     .. versionadded:: v0.17

   :term:`b4.ty-send-email`
     When set, tells ``b4 ty`` to send email directly instead of writing
     out ``.thanks`` files.

     Default: ``no``

     .. versionadded:: v0.11

.. _review_settings:

``review`` settings (alpha)
~~~~~~~~~~~~~~~~~~~~~~~~~~~
These settings control ``b4 review`` TUI behaviour.

.. warning::

   ``b4 review`` is a **technology preview**. These configuration options may
   change in incompatible ways between releases.

.. glossary::
   :sorted:

   :term:`b4.review-default-take-method`
     The default take method to pre-select in the Take dialog. Valid
     values are ``merge``, ``linear``, and ``cherry-pick``. If not set,
     b4 picks the default heuristically: ``merge`` for multi-patch
     series with a cover letter, and ``linear`` for single-patch series
     or series where the author provided no cover letter (a merge
     commit's message comes from the cover letter, so there is nothing
     to build it from). Setting this option overrides the heuristic.

     Default: ``None`` (heuristic)

     .. versionadded:: v0.15

     .. versionchanged:: v0.16
        Series without a cover letter now default to ``linear``.

   :term:`b4.review-thank-and-archive`
     When ``yes``, the *thank and archive on delivery* checkbox in the
     Take dialog starts checked, so a fully accepted take chains
     straight into the thank-you flow and the series is archived
     automatically once the thank-you message is actually delivered
     (immediately for a direct send, or when the queued message goes
     out). The checkbox can still be toggled per take. See
     :ref:`thank and archive in one motion <review_take_thank_archive>`.

     Default: ``no``

     .. versionadded:: v0.16

   :term:`b4.review-perpatch-check-cmd`
     Command to run once per patch when CI checks are triggered (``c`` in
     the tracking list). Each patch is piped to stdin as an RFC 2822
     message. The command must print a JSON array of result objects to
     stdout (see :ref:`ci_check_protocol`). If this option is defined
     multiple times, all commands are run. If it is not defined and b4
     finds ``scripts/checkpatch.pl`` at the top of your git tree,
     ``checkpatch.pl`` is used automatically. When Patchwork is
     configured (:term:`b4.pw-url` and :term:`b4.pw-project`), Patchwork
     CI results are also fetched automatically.

     The special value ``_builtin_checkpatch`` invokes the built-in
     checkpatch handler without forking a subprocess.

     Default: ``None``

     .. versionadded:: v0.15

   :term:`b4.review-series-check-cmd`
     Command to run once per series when CI checks are triggered (``c``
     in the tracking list). The cover letter (or first patch if there is
     no cover) is piped to stdin as an RFC 2822 message. Same JSON
     protocol as :term:`b4.review-perpatch-check-cmd`. If defined
     multiple times, all commands are run.

     Default: ``None``

     .. versionadded:: v0.15

   :term:`b4.kernelci-git-url`
     Repository URL as recorded by the KernelCI Dashboard. Setting this
     enables the built-in KernelCI series check in ``b4 review``. Requires
     the ``kernelci`` extra. See :ref:`review_kernelci` for setup and
     result matching.

     For ``b4 pr --check-kernelci``, this overrides the advertised repository
     URL, for example when KernelCI indexes an HTTPS alias of a Git URL.
     Without an override, the pull request's repository URL is used.

     Default: ``None``

     .. versionadded:: v0.17

   :term:`b4.kernelci-git-branch`
     Branch name used by KernelCI, when it differs from the local target
     branch recorded by b4. The commit remains the recorded target commit.

     For ``b4 pr --check-kernelci``, this overrides the pull request's
     branch. Tagged pull requests require this setting because a tag does
     not identify the branch indexed by KernelCI. The queried commit is
     always the pull-request tip. See :ref:`pr_kernelci`.

     Default: the branch of the latest recorded take, or the advertised
     branch for pull requests

     .. versionadded:: v0.17

   :term:`b4.kernelci-origin`
     Result origin to query in the KernelCI Dashboard.

     Default: ``maestro``

     .. versionadded:: v0.17

   :term:`b4.kernelci-settings`
     Path to a kci-dev TOML settings file. Relative paths follow
     :ref:`config_file_paths`. Only an explicitly configured file is read.
     Without this setting, kci-dev uses the production Dashboard API.
     Also enables KernelCI checks for patchsets requested from the TUI.
     Authenticated requests use ``api``, ``pipeline`` and ``token`` from
     the selected instance. Keep tokens in that file, not Git configuration.

     Default: ``None``

     .. versionadded:: v0.17

   :term:`b4.kernelci-instance`
     Instance name in the kci-dev settings file. An unknown instance
     produces a warning instead of falling back to production.

     Default: ``default_instance`` from the settings file, if present

     .. versionadded:: v0.17

   :term:`b4.kernelci-checkout-node`
     Default checkout node ID in the KernelCI test request dialog. The
     checkout must have completed successfully on the selected instance.
     Its repository, branch and commit are displayed before submission.

     Default: ``None``

     .. versionadded:: v0.17

   :term:`b4.kernelci-job-filter`
     Comma-separated job filters prefilled in the KernelCI request dialog.
     An empty value requests all matching jobs available to the instance.

     Default: ``None``

     .. versionadded:: v0.17

   :term:`b4.kernelci-platform-filter`
     Comma-separated platform filters prefilled in the KernelCI request
     dialog. An empty value does not restrict platforms.

     Default: ``None``

     .. versionadded:: v0.17

   :term:`b4.review-target-branch`
     The default *destination* branch for taking patches — the branch a
     take lands on once you accept a series. This is also used in the
     notification shown when the TUI is launched from a review branch,
     to tell you which branch to switch to for the tracking list. If
     not set, b4 falls back to ``master`` or ``main``.

     This option supports multiple values. When multiple branches are
     configured (e.g. ``sound/for-next`` and ``regulator/for-next``),
     all of them appear in the suggestion list for the take dialog and
     the ``t`` keybinding in the tracking TUI. When exactly one value
     is configured, it is used as the automatic default; when two or
     more are configured, the per-series target (set via ``t``) takes
     priority instead.

     Note that this option does not choose the *base* the series is
     applied on when starting a review — use
     :term:`b4.review-apply-base` for that.

     Default: ``None``

     .. versionadded:: v0.15

   :term:`b4.review-check-landed`
     Remotes to check for patches that have already landed — for
     example, patches from a multi-subsystem series that another
     maintainer took. Name remotes you already have, such as a
     ``linux-next`` remote::

         git config --add b4.review-check-landed linux-next
         git config --add b4.review-check-landed net-next

     When you update tracked series (``u``, ``U`` or ``b4 review
     cron``), b4 reads the remote-tracking branches of these remotes
     and marks the patches it finds there as landed. b4 never fetches
     for this, so the result is only as fresh as your last ``git
     fetch``. Names that are not remotes in the repository are
     reported and ignored.

     Every branch of a listed remote counts, not only its main one. Only
     list remotes where a patch on any branch means that somebody took
     it: a shared tree that also carries testing or work-in-progress
     branches would mark the patches on those as landed, too.

     This option supports multiple values. It is only read from your
     own git configuration, never from a ``.b4-config`` file. See
     :ref:`review_landed` for how patches are matched and what landed
     patches look like.

     Default: ``None``

     .. versionadded:: v0.17

   :term:`b4.review-apply-base`
     The base commit to pre-fill in the base selection dialog shown
     when starting a review or upgrading a tracked series to a newer
     revision. Accepts anything that resolves to a commit — ``HEAD``,
     a branch name, a tag, or a SHA::

         git config b4.review-apply-base HEAD

     When set and resolvable, this value takes priority over the base
     specified by the series itself and over b4's own guess; what b4
     would have picked automatically is still shown in the dialog
     hint, so no information is lost. When the configured value does
     not resolve to a commit in the repository, b4 warns in the hint
     and falls back to the automatic detection.

     This only controls the pre-filled suggestion — the dialog input
     remains editable and the base is validated when you confirm.

     Default: ``None``

     .. versionadded:: v0.16

   :term:`b4.review-reply-template`
     Path to a template file (see :ref:`config_file_paths`) used to wrap
     outgoing review replies sent from the review TUI (both per-patch
     replies and the cover-letter reply). The template must contain the
     ``${reply}`` placeholder, which expands to the reply content itself
     — the quoted patch
     context, your comments, and any trailers. Substitution follows
     the same rules as the ``b4 ty`` thank-you templates
     (``string.Template`` syntax; lines starting with ``#`` are
     removed). Available placeholders: ``${reply}``, ``${fromname}``,
     ``${firstname}``, ``${fromemail}``, ``${subject}``,
     ``${sentdate}``, ``${msgid}``, ``${myname}``, ``${myemail}``,
     ``${signature}``. See ``review-reply-template.example`` shipped
     with b4 for a commented starting point.

     If the rendered reply does not already contain a signature
     delimiter (``-- `` on its own line), your email signature is
     still appended automatically, so most templates do not need
     ``${signature}``.

     Default: ``None``

     .. versionadded:: v0.16

   :term:`b4.review-no-patatt-sign`
     Instructs b4 not to patatt-sign outgoing review emails (review replies,
     follow-up replies, and thank-you messages). This mirrors the
     :term:`b4.send-no-patatt-sign` option for ``b4 send``. Can also be
     set per-session with the ``--no-sign`` flag on ``b4 review tui``.

     Default: ``no``

     .. versionadded:: v0.15

   :term:`b4.custom-msgid-cmd`
     Command whose stdout is used as the Message-Id for outgoing replies
     and notifications: review replies and follow-up replies (sent over
     SMTP from the review TUI, bypassing any ``sendemail-validate`` hook),
     and ``b4 ty`` thank-you notes. The surrounding angle brackets are
     optional. If the command is unset, produces no output, or fails, b4
     falls back to its built-in ``<...@b4>`` id::

         git config b4.custom-msgid-cmd ~/bin/my-msgid.py

     The command runs once per message, so it must emit a *unique* id each
     time, or threading will break. Patch series sent with
     ``b4 prep``/``b4 send`` are **not** affected -- they keep their own
     templated message-ids -- and neither do synthetic ``b4 pr`` GIT PULL
     messages, whose ids are deliberately derived from the pull request.

     Default: ``None``

     .. versionadded:: v0.16

   :term:`b4.review-tui-disable-mouse`
     Disable mouse support in the review TUI. When set, the terminal's
     native text selection works normally instead of being captured by the
     TUI. Can also be set per-session with ``--no-mouse`` on
     ``b4 review tui``.

     Default: ``no``

     .. versionadded:: v0.15

   :term:`b4.review-agent-command`
     The command to invoke for AI-assisted review (triggered by the ``a``
     keybinding). Both this option and :term:`b4.review-agent-prompt-path`
     must be set for the agent feature to be available in the review TUI.
     Also used by ``b4 review batch agent`` when
     :term:`b4.review-agent-batch-command` is unset.

     ``{review_dir}`` in the command is replaced with the absolute path of
     the directory the agent writes its review to: ``b4-review/<tip-sha>``
     in the repository's common git directory (``.git`` in an ordinary
     checkout). Use it to give a sandboxed agent write access to that
     directory. b4 creates the directory before starting a command that
     uses the placeholder. Replacement happens after argument parsing, so
     a path containing spaces remains a single argument.

     Default: ``None``

     .. versionadded:: v0.15

   :term:`b4.review-agent-batch-command`
     The command to invoke for ``b4 review batch agent``. When set, it
     overrides :term:`b4.review-agent-command` for batch runs only; otherwise
     batch runs use :term:`b4.review-agent-command`. Configure a command that
     runs without interaction and exits after completing the review.
     It uses the same :term:`b4.review-agent-prompt-path` as the review TUI,
     whose ``a`` keybinding continues to use :term:`b4.review-agent-command`.

     ``{review_dir}`` works as in :term:`b4.review-agent-command`. The
     directory is outside the worktree a batch agent runs in, so a
     sandboxed agent needs write access to it. For example::

       review-agent-batch-command = codex exec --sandbox workspace-write --add-dir {review_dir}

     Default: ``None``

     .. versionadded:: v0.17

   :term:`b4.review-agent-prompt-path`
     Path to a file containing the prompt to use with the review agent.
     Both this option and :term:`b4.review-agent-command` must be set for
     the agent feature to be available in the review TUI. Batch runs require
     this option and either :term:`b4.review-agent-batch-command` or
     :term:`b4.review-agent-command`. A sample prompt is included in
     ``misc/agent-reviewer.md`` in the b4 source tree and can be adapted to
     your project's review guidelines.

     Relative paths are resolved as described in :ref:`config_file_paths`.

     Default: ``None``

     .. versionadded:: v0.15

   :term:`b4.sashiko-url`
     Base URL of a `sashiko.dev <https://sashiko.dev>`_ instance to use
     for AI-powered code review. When set, b4 automatically queries the
     sashiko API for review findings as part of CI checks and integrates
     sashiko inline review comments into the diff view. Inline comments
     appear attributed to ``sashiko.dev`` with a provenance link back to
     the sashiko web interface.

     Example::

         sashiko-url = https://sashiko.dev

     Default: ``None``

     .. versionadded:: v0.15

.. _patchwork_settings:

Patchwork integration settings
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
If your project uses a patchwork server, setting these allows you to
integrate your b4 workflow with patchwork.

.. glossary::
   :sorted:

   :term:`b4.pw-accept-state`
     Enabling this option makes ``b4 ty`` set the status of any applied patches
     to the specified state. For example::

         pw-accept-state = accepted

     ``b4 review`` uses it too: taking a series as accepted, and archiving
     a series after the thank-you is sent, set this state in Patchwork.
     When it is not set, ``b4 review`` does not change the Patchwork state.

     Default: ``None``

     .. versionchanged:: v0.17
        Also used by ``b4 review``.

   :term:`b4.pw-discard-state`
     Enabling this option makes ``b4 ty -d`` set the status of any matching
     patches to the specified state. For example::

         pw-discard-state = rejected

     Default: ``None``

   :term:`b4.pw-key`
     The API key from your user profile to use when authenticating with the
     patchwork server.

     Default: ``None``

   :term:`b4.pw-project`
     The name of the patchwork project, exactly as seen in the URL
     sub-path. For example::

         pw-project = linux-usb

     Default: ``None``

   :term:`b4.pw-review-state`
     Enabling this option makes ``b4 am`` or ``b4 shazam`` automatically set
     the review status of the retrieved patches. For example::

         pw-review-state = under-review

     ``b4 review`` uses it too: checking out a series for review sets this
     state in Patchwork. When it is not set, ``b4 review`` does not change
     the Patchwork state.

     Default: ``None``

     .. versionchanged:: v0.17
        Also used by ``b4 review``.

   :term:`b4.pw-show-states`
     The Patchwork states of the patches the ``b4 review`` Patchwork
     browser lists. Takes a comma- or space-separated list of state
     slugs, and may be given more than once. Use this if your project
     uses custom states for patches that still need attention. For
     example::

         pw-show-states = new, needs-ack

     Series whose state changes to one outside this list stay in the
     listing until the next refresh, but are dimmed. Custom states in
     this list are also offered when you change a series' state.

     Check the spelling of custom states: Patchwork does not report an
     unknown state as an error. It returns an empty listing instead,
     even when the other states in the list are valid.

     A project can set this for all its maintainers in the ``.b4-config``
     file at the top of the tree.

     Default: ``new, under-review``

     .. versionadded:: v0.17

   :term:`b4.pw-url`
     The URL of your patchwork server. Note, that this should point at the
     top-level of your patchwork installation and **not** at the project patch
     listing. For example::

         pw-url = https://patchwork.kernel.org/

     Default: ``None``

   :term:`b4.pw-user`
     Your username on the patchwork server. When this is set and
     :term:`b4.pw-key` is not, b4 asks your git credential helpers for the
     password of this user on the :term:`b4.pw-url` host, and uses it as
     the API key. This lets you keep the key in a password manager instead
     of storing it in plain text in your git config. b4 asks at most once
     per invocation. For example::

         pw-url = https://patchwork.kernel.org/
         pw-user = jdoe

     To store the key with a credential helper that supports it::

         printf 'protocol=https\nhost=patchwork.kernel.org\nusername=jdoe\npassword=%s\n' \
             "$PW_API_KEY" | git credential approve

     You can also get the key from a password manager by placing the
     following in your ``.gitconfig``::

         [credential "https://jdoe@patchwork.kernel.org"]
             helper = "!f() { echo password=$(pass korg-patchwork-token); }; f"

     The username in the credential URL must be the same as ``pw-user``,
     or git does not use this helper.

     b4 never asks for the key on the terminal. If no helper returns a
     password, b4 works as if patchwork is not configured. In ``b4 review``,
     b4 only runs the helpers when you first use a patchwork feature.

     This setting is ignored in the in-tree ``.b4-config`` file, but
     :term:`b4.pw-url` is not, so a repository can choose the host that
     b4 asks the helpers about. Always limit a helper like the one above
     to the URL of your patchwork server. A helper under a plain
     ``[credential]`` section answers for every host, and would give your
     key to any server that a ``.b4-config`` file names.

     Default: ``None``

     .. versionadded:: v0.17

.. _contributor_settings:

Contributor-oriented settings
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. glossary::
   :sorted:

   :term:`b4.prep-base-tree`
     The tree to name in the ``base-tree:`` footer of every series in this
     repository: an ``https://`` or ``git://`` URL, optionally followed by
     a branch, or ``none`` to leave the footer out. A ``base-tree:`` line
     in ``b4 prep --edit-deps`` wins over it. When neither is set, b4 only
     names a tree that ``MAINTAINERS`` lists (see :ref:`prep_base_tree`).
     B4 doesn't accept this setting from ``.b4-config``, so a
     repository you clone can't choose a URL for your email.

     Default: ``None``

     .. versionadded:: v0.17

   :term:`b4.prep-cover-strategy`
     Alternative cover letter storage strategy to use, in case you don't
     want to use the default ``commit`` strategy. See
     :ref:`prep_cover_strategies`.

     Default: ``commit``

   :term:`b4.prep-cover-template`
     Path to the template to use for the cover letter (see
     :ref:`config_file_paths`). The template supports the following tokens:

     * ``${cover}``: the content of the cover letter itself
     * ``${shortlog}``: the ``git shortlog`` output for the series
     * ``${diffstat}``: the ``git diff --stat`` output for the series
     * ``${range_diff}``: the ``git range-diff`` output against the previous revision of the series
     * ``${base_commit}``: the base commit of the series
     * ``${base_tree}``: the whole ``base-tree:`` footer line, or nothing
       when b4 has no tree to name (see :ref:`prep_base_tree`)
     * ``${change_id}``: the change-id of the series
     * ``${signature}``: your signature, either from ``~/.signature`` if found, or from your Git config

     Default: ``None``

   :term:`b4.prep-perpatch-check-cmd`
     The command to use when running ``--check``. The command is run once for each
     patch to check. The patch file to check is piped through stdin. If this
     config is defined multiple times, all commands will be run. If this config is
     not defined and b4 finds ``scripts/checkpatch.pl`` at the top of your git
     tree, it uses the command shown below by default.

     Default: ``./scripts/checkpatch.pl -q --terse --no-summary --mailback --showfile``

     .. versionadded:: v0.14

   :term:`b4.prep-pre-flight-checks`
     You can use this to turn off some or all pre-flight checks that b4 runs
     prior to sending out patches. To cancel all checks::

         [b4]
         prep-pre-flight-checks = disable-all

     To turn off specific checks, list each one of them, separated by
     comma::

         [b4]
         prep-pre-flight-checks = disable-needs-auto-to-cc, needs-checking

     This setting may also be shipped in a project's ``.b4-config`` so the
     decision is shared with all contributors.

     .. versionadded:: v0.14

   :term:`b4.prep-pre-rewrite-hook`
     A command to run before any operation that rewrites history on a prep
     branch (e.g. updating the cover letter, applying trailers, or enrolling
     with the ``commit`` strategy).  If the command exits with a non-zero
     status, the operation is aborted.  This is useful for tools like Stacked
     Git that maintain their own branch state::

         [b4]
         prep-pre-rewrite-hook = stg commit --all

     Default: ``None``

     .. versionadded:: v0.15

   :term:`b4.prep-post-rewrite-hook`
     A command to run after a successful history rewrite on a prep branch.  A
     non-zero exit status is logged as a warning but does not undo the
     rewrite::

         [b4]
         prep-post-rewrite-hook = stg repair

     Default: ``None``

     .. versionadded:: v0.15

   :term:`b4.send-auto-cc-cmd`
     The command to use for obtaining the list of "Cc:" recipients. The command is
     run once for each patch in the series. Each patch file is piped through
     stdin. If b4 finds ``scripts/get_maintainer.pl`` at the top of your git tree,
     it uses the command shown below by default.

     Default: ``scripts/get_maintainer.pl --nogit --nogit-fallback --nogit-chief-penguins --norolestats --nom``

   :term:`b4.send-auto-to-cmd`
     The command to use for obtaining the list of "To:" recipients. The command is
     run once for each patch in the series. Each patch file is piped through
     stdin. If b4 finds ``scripts/get_maintainer.pl`` at the top of your git tree,
     it uses the command shown below by default.

     Default: ``scripts/get_maintainer.pl --nogit --nogit-fallback --nogit-chief-penguins --norolestats --nol``

   :term:`b4.send-endpoint-web`
     The web submission endpoint to use. See :ref:`web_endpoint`.

     Default: ``None``

   :term:`b4.send-no-patatt-sign`
     Instructs b4 not to sign patches with patatt before sending them. Note, that
     using the web submission endpoint requires using signed patches.

     Default: ``no``

   :term:`b4.send-me-too`
     Controls if you get your own copy of the mail that b4 sends:

     ``yes``
       Add your address to the Cc if you are not a recipient already.
     ``no``
       Do not add your address, but keep it if the message you reply to
       already included you.
     ``never``
       Remove your address from the To and Cc.

     ``b4 send`` has no message to reply to, so it removes your address
     both with ``no`` and with ``never``. Thank-you notes do not follow
     this setting, see :term:`b4.ty-me-too`.

     Default: ``yes``

     .. versionadded:: v0.16

     .. versionchanged:: v0.17
        Replies sent from ``b4 review`` and ``b4 bugs`` follow this
        setting as well, and ``never`` is a new value.

   :term:`b4.send-prefixes`
     Extra prefixes to add to ``[PATCH]`` (e.g. ``RFC mydrv``).

     This setting can be replaced for a series with ``b4 prep --set-prefixes``.

     Default: ``None``

     .. versionadded:: v0.11

   :term:`b4.send-presubject`
     Identifiers to include before ``[PATCH]``. These **must** be enclosed
     with brackets. For example::

         [b4]
         send-presubject = "[myproject]"

     This setting can be replaced for a series with ``b4 prep --set-presubject``.

     Default: ``None``

     .. versionadded:: v0.15

   :term:`b4.send-same-thread`
     When sending a new version of a series, send it in the same thread as
     the previous version. The config supports the following values:

     * ``yes``, ``true``, ``y``: B4 sends the first message of the new series as a
       reply to the previous version's cover letter.
     * ``shallow``: B4 sends the first message of the new series as a reply to the
       first version's cover letter.
     * ``no``: B4 does not send the new version of the series in the same thread
       as any previous version.

     Default: ``no``

     .. versionadded:: v0.13

     .. versionchanged:: v0.15
        Added ``shallow`` config value.

   :term:`b4.send-series-bcc`
     A comma-separated list of addresses to always add to the "Bcc:" list.
     Recipients in this list will always receive the series regardless of
     any exclusion filters (such as the ``--not-me-too`` flag or the
     :term:`b4.email-exclude` configuration setting).
     See :ref:`prep_recipients`.

     This setting is ignored in the in-tree ``.b4-config`` file, because
     no message header shows these recipients.

     Default: ``None``

   :term:`b4.send-series-cc`
     A comma-separated list of addresses to always add to the "Cc:" header.
     See :ref:`prep_recipients`.

     Default: ``None``

   :term:`b4.send-series-to`
     A comma-separated list of addresses to always add to the "To:" header.
     See :ref:`prep_recipients`.

     Default: ``None``

To document
-----------

.. glossary::
   :sorted:

   :term:`b4.gh-api-key`
     Deliberately undocumented because the feature is incomplete and poorly
     tested.

.. _`patatt`: https://pypi.org/project/patatt/
