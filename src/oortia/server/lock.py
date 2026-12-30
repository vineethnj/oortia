"""A login that can only run OORTIA's reading script. The server itself enforces it, whatever anyone sends."""

from .reader import script

ABOUT = """This prints a script. With it you can make a login that can only be read, even if its key is stolen.
On the server, as root:
  1. Save the script as /usr/local/bin/oortia-look, then run: chmod 755 /usr/local/bin/oortia-look
  2. Make a login for it:   useradd --create-home --shell /bin/sh oortia
  3. Let it run only that:  echo 'oortia ALL=(root) NOPASSWD: /usr/local/bin/oortia-look ""' > /etc/sudoers.d/oortia
  4. Put your public key in /home/oortia/.ssh/authorized_keys, on one line, with this in front of it:
     restrict,command="sudo -n /usr/local/bin/oortia-look"
Then, on your computer: oortia connect server oortia@<address>
Do this again after you update OORTIA, because the script can change."""


def lock() -> str:
    return "#!/bin/sh\n# OORTIA's reading script. It only reads. Owned by root, so that the login it serves cannot change it.\n" + script(False)
