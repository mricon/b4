pr: working with pull requests
==============================
In addition to working with patches and patch series, b4 is also able to
work with pull requests. It provides the following benefits as opposed
to using git directly:

* it can check if the pull request has already been applied before
  performing a git fetch
* it will check the signature on the tag (or tip commit)
* it can track applied pull requests and send replies to submitters
  (using ``b4 ty``)
* it can explode a pull request into a series of patches for code review
  purposes

Basic usage is very similar to ``b4 am``::

    b4 pr <msgid>

By default, this will fetch the pull request into ``FETCH_HEAD``.

Optional flags
--------------

``-g GITDIR, --gitdir GITDIR``
  This specifies (or overrides) the git directory where the pull request
  should be applied.

``-b BRANCH, --branch BRANCH``
  After fetching the pull request into ``FETCH_HEAD``, check it out as a
  new branch with the name specified.

``-c, --check``
  Check if the specified pull request has already been applied.

``--check-kernelci``
  Show existing KernelCI results for the advertised pull-request tip.
  This is a separate lookup operation: it does not fetch commits, create
  branches, record thanks, update Patchwork, or send mail. See
  :ref:`pr_kernelci` for configuration and exit statuses.

  .. versionadded:: v0.17

``--thanks-record, --no-thanks-record``
  Controls whether b4 records retrieved pull requests for future
  ``b4 ty`` thank-you generation. Overrides the :term:`b4.thanks-record`
  configuration setting. Does not affect :term:`b4.pw-review-state`
  updates.

  .. versionadded:: v0.17

.. _pr_kernelci:

Checking KernelCI results
-------------------------

Install the optional dependency from your b4 source checkout::

    python3 -m pip install '.[kernelci]'

Check a received pull request before fetching it::

    b4 pr --check-kernelci <msgid-or-url>

You can also check a prepared pull-request email before sending it::

    b4 pr --check-kernelci < pull-request.eml

The message must identify a repository and a remotely available ref.
b4 checks that the advertised commit matches the remote tip. It queries
that commit, regardless of your current ``HEAD`` or ``FETCH_HEAD``. The
commit must already have results in KernelCI; this command does not submit
jobs. The lookup does not perform the signature verification that a normal
``b4 pr`` fetch performs.

The repository URL and branch must match those indexed by KernelCI. b4
uses the advertised repository URL and branch by default. For a different
URL spelling or a tagged pull request, provide the tested coordinates::

    b4 -c b4.kernelci-git-url=https://example.org/linux.git \
       -c b4.kernelci-git-branch=for-next \
       pr --check-kernelci <msgid-or-url>

A tag name is not used as a branch name. If the tested branch cannot be
determined, b4 reports a warning and does not query KernelCI. The same
:term:`b4.kernelci-settings`, :term:`b4.kernelci-instance` and
:term:`b4.kernelci-origin` settings apply to pull requests and
:ref:`review checks <review_kernelci>`.

Each invocation retrieves a fresh snapshot. The output includes the full
commit, repository, branch, origin, build/boot/test counts, and a link to
the summary on the selected API. Exit statuses are:

* ``0``: all reported results passed, with results in all three categories.
* ``1``: at least one reported result failed or errored.
* ``2``: the lookup is inconclusive, including missing results, unknown or
  unfinished statuses, an unavailable service, or invalid configuration.

These statuses describe reported results, not completion of every scheduled
job or a regression comparison. A failure may predate the pull request.
``--check-kernelci`` cannot be combined with ``--check``, ``--branch``,
``--explode`` or its output/sending options. Ordinary ``b4 pr`` invocations
do not run this lookup automatically.

Exploding pull requests
-----------------------
Pull requests are useful, but if the maintainer needs to do more than
just accept or reject it, providing code review commentary on a PR can
be difficult. For this reason, b4 can convert a pull request into a
mailbox full of patches, as if the pull request was sent as a patch
series. The exploded pull request will retain the correct author and
To/Cc headers.

``-e, --explode``
  Instructs b4 to convert a pull request to a series of patches and save
  them as a mailbox file.

``-o OUTMBOX, --output-mbox OUTMBOX``
  If ``-o`` is not provided, the mailbox name will be based on the
  message-id of the pull request and saved in the local directory. This
  allows overriding that with a different path and name.

Explode archival features
~~~~~~~~~~~~~~~~~~~~~~~~~
.. note::

   These are experimental features that were developed for internal
   kernel.org use.

The following flags are mostly useful when b4 is used
for archival purposes. One of the goals of this feature was to make it
possible to save pull requests, which are transient by nature, into an
archival public-inbox so they can be analyzed by archivists at a later
date if necessary.

``-f MAILFROM, --from-addr MAILFROM``
  When exploding pull requests, use this email address
  in the From header, instead of reusing the same From as in the pull
  request.

  .. deprecated:: v0.10

``-s SENDIDENTITY, --send-as-identity SENDIDENTITY``
  When resending pull requests as patch series, use
  this sendemail identity.

  .. deprecated:: v0.10

``--dry-run``
  Force a --dry-run on ``git-send-email`` invocation.

  .. deprecated:: v0.10
