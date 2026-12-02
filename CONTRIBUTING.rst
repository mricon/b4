Contributing to b4
==================

Thank you for your interest in contributing to b4!

Source code
-----------
The current b4 source code can be found at::

  git clone https://git.kernel.org/pub/scm/utils/b4/b4.git/

Submitting contributions
------------------------
Contributions should be sent as patches via email to **tools@kernel.org**.
Please include a clear description of your changes and the reasoning
behind them.

You can use ``b4`` itself to prepare and send your patches::

  b4 prep
  b4 send

You do not need a perfect patch to start. If you want a new feature or
a change in behaviour, a patch is often the best way to show exactly
what you mean, even if it is rough. It is much easier to discuss working
code than a description.

How patches are reviewed
------------------------
Every patch is reviewed to make sure it fits the overall direction and
plans of the project. This means your patch may be reworked or adjusted
before it is accepted. Depending on how much needs to change, the patch
will be:

- **applied as-is**, when no changes are needed;
- **amended with a note**, when small changes are needed; the note
  goes below your ``Signed-off-by:`` trailer and says what was changed,
  for example::

    Signed-off-by: Your Name <your.email@example.com>
    [maintainer: renamed the option, added tests]

- **rewritten**, when larger changes are needed; you still get credit
  through ``Co-developed-by:`` and ``Signed-off-by:`` trailers with
  your name.

A reworked patch does not mean your work was not useful. Your patch
showed what was needed, and that is often the hardest part.

Licensing
---------
This project is licensed under the `GNU General Public License, version 2
or later (GPL-2.0+) <COPYING>`_. By submitting a contribution, you agree
to license your work under this license.

Developer Certificate of Origin
--------------------------------
All contributions must include a ``Signed-off-by:`` trailer in each
commit message, certifying that you wrote or otherwise have the right to
submit the code under the project's open source license. This follows the
`Developer Certificate of Origin (DCO) <DCO>`_ process used by the Linux
kernel and many other open source projects.

To add your sign-off, use ``git commit -s`` or manually append the
following line to your commit message::

  Signed-off-by: Your Name <your.email@example.com>

AI-assisted contributions
~~~~~~~~~~~~~~~~~~~~~~~~~
Contributions written fully or partly with LLMs and other AI tools are
accepted. They go through the same review as any other patch (see
`How patches are reviewed`_), and they must follow the rules below.

AI agents (LLMs, coding assistants, etc.) are NOT permitted to use
``Signed-off-by:`` or ``Co-developed-by:`` trailers, as they cannot
certify the DCO. Additionally, ``Co-developed-by:`` trailer format
requires an email address and AI agents typically use bogus addresses
that interfere with patch-based workflows where valid contact
information is expected.

When a contribution is made with AI assistance, the AI tool MUST be
credited with an ``Assisted-by:`` trailer that includes the full model
version identifier. For example::

  Signed-off-by: Your Name <your.email@example.com>
  Assisted-by: claude-opus-4-6-20250925

The human contributor remains responsible for reviewing all AI-generated
changes, ensuring correctness, and certifying the DCO via their own
``Signed-off-by:`` trailer. The machine does not have any agency and
therefore you, the human, are the sole entity responsible for all
decisions.
