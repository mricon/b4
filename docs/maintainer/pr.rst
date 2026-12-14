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

``--thanks-record, --no-thanks-record``
  Controls whether b4 records retrieved pull requests for future
  ``b4 ty`` thank-you generation. Overrides the :term:`b4.thanks-record`
  configuration setting. Does not affect :term:`b4.pw-review-state`
  updates.

  .. versionadded:: v0.17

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

.. _sending_pull_requests:

Sending pull requests
---------------------
b4 can also send pull requests to the maintainer upstream of you. Tag
the work you want pulled with a signed tag, push the tag, and then run::

    b4 pr --send <tag> --base <upstream-branch>

The message uses the same layout as ``git request-pull``, so people and
tools that read pull requests (such as pr-tracker-bot) understand it.
The first line of the tag message becomes the subject, after
``[GIT PULL]``. b4 opens the message in your editor before sending it,
so you can add a greeting or change the recipients. After that, b4
shows who the message goes to and waits for you to press Enter. Press
Ctrl-C instead to send nothing.

To send pull requests from a script, as you would with
``git request-pull``, turn off both the editor and the question::

    b4 pr --send <tag> --base <upstream-branch> --no-edit --yes

The checks still run, and b4 exits with an error if one of them fails.

If the message does not go out after you edited it, for example
because the mail server refused it, b4 saves your text to a file and
tells you where it is.

b4 does a few things that ``git request-pull`` does not:

* it checks that the tag is signed, and that the signature is good
* it checks that the tag is pushed: the repository in the pull request
  must have the same tag object as you do, so it also notices a tag
  that you changed after pushing it
* it puts the URL that others can fetch from into the pull request, not
  the one you fetch from (see below)
* it sends the message itself, through the mail server that
  ``b4 send`` uses

If a check fails, b4 does not send the pull request. To send it anyway,
use ``--no-verify``.

.. note::

   ``b4 pr --send`` needs a mail server, set up as for
   ``git send-email``. It cannot send through the
   :ref:`web submission endpoint <web_endpoint>` yet. If the endpoint
   is all you have, save the message with ``-o`` and send that file
   with your mail client.

Which URL goes into the pull request
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Many maintainers fetch and push over ssh, for example with a
``url.<base>.insteadOf`` setting that rewrites the https URL of their
tree. ``git request-pull`` uses the rewritten URL, which nobody else
can fetch from. b4 looks for the public URL of your tree instead:

1. The remote that the tag is pushed to: ``--remote``, or else the push
   remote of the current branch (``branch.<name>.pushRemote``, then
   ``remote.pushDefault``), or else the remote it tracks.
2. The ``b4-public-url`` setting of that remote, if there is one::

       [remote "spi"]
           b4-public-url = https://git.kernel.org/pub/scm/linux/kernel/git/username/spi.git

3. Otherwise, the ``b4-check-repo`` setting of that remote (see
   :term:`b4.thanks-check-repo`).
4. Otherwise, the URL of that remote, as you wrote it in your git
   configuration, without ``insteadOf`` rewrites.

If the URL from step 3 or 4 is an ssh URL for git.kernel.org
(``gitolite.kernel.org``), github.com or gitlab.com, b4 uses the https
URL of the same repository. A ``b4-public-url`` is used as you wrote
it.

To use a different URL just once, pass ``--url``.

.. note::

   b4 looks for the tag at the URL in the pull request, the same way the
   person pulling will fetch it. For this check, b4 leaves out your
   ``url.<base>.insteadOf`` rules, so they can't send it somewhere else.
   The rest of your git configuration, such as proxy settings, still
   applies. Mirrors such as git.kernel.org can
   take a few minutes to show a tag that you just pushed. If b4 says
   that it cannot find the tag, wait a little and try again.

Options for sending
~~~~~~~~~~~~~~~~~~~
``--send TAG``
  Send a pull request for this tag.

``--base BASE``
  The commit or branch the pull request starts from. Defaults to
  :term:`b4.pr-send-base`.

``--remote REMOTE``
  The remote the tag is pushed to.

``--url URL``
  The repository URL to put into the pull request.

``--to ADDR``, ``--cc ADDR``
  Add recipients. You can use these more than once. See also
  :term:`b4.pr-send-to` and :term:`b4.pr-send-cc`.

``--cc-contributors``
  Copy the authors of the commits in the pull request. See also
  :term:`b4.pr-send-cc-contributors`.

``--patch``
  Add the full diff after the diffstat.

``--no-verify``
  Send the pull request even if the tag is not signed or not pushed.

``--no-edit``
  Do not open the message in your editor first. b4 still asks before
  it sends the message.

``-y``, ``--yes``
  Send the message without asking first.

``--no-sign``
  Do not add a patatt signature to the message. See also
  :term:`b4.send-no-patatt-sign`.

``-o FILE``
  Save the message to this file instead of sending it.

``--dry-run``
  Show the message instead of sending it.

.. versionadded:: v0.17
