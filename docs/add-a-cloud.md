# Add a cloud company

Every company is one file in `src/oortia/cloud/`. The checks are already written and work for all of them. A new file only has to say what is there, in OORTIA's own words.

The shortest example is [hetzner.py](../src/oortia/cloud/hetzner.py).

1. **Copy it** and change the names. Add the company to `COMPANIES` in [\_\_init\_\_.py](../src/oortia/cloud/__init__.py).
2. **List the addresses it may read.** Use the company's official description. Leave out every address that answers with a password, a key or a transfer code, even if it only reads. Everything that is not on the list is refused.
3. **Find the login** the person already has, in [logins.py](../src/oortia/cloud/logins.py). Look where the company's own tool keeps it. Never ask for a key, print it or store it.
4. **Say who it is.** `who()` returns the account, so that a person can confirm it.
5. **Fill in the facts** you can get, such as `servers`, `disks` or `databases`, and list them in `covers`. The words are explained in [facts.py](../src/oortia/cloud/facts.py). If the company does not say something, leave it `None`. OORTIA then reports it as "not checked". Never write "fine" when you do not know.
6. **Say what you cannot see** in `blind`, and how to make a read-only login in `login`. Use `note()` for something in this one account that OORTIA cannot judge, and `troubles()` if the company itself reports a problem, such as an unpaid bill.
7. **Test it.** Add two pretend accounts to [pretend.py](../tests/pretend.py), one healthy and one with every problem you can plant. Say in [test_cloud.py](../tests/test_cloud.py) what must be found. [test_cloud_reports.py](../tests/test_cloud_reports.py) shows the mistakes that are easy to make.
8. **Compare it with the official description.** Add the address of the description to [official.py](../tests/official.py) and run it. It finds fields that do not exist.

```
uv run pytest tests/test_cloud.py tests/test_cloud_reports.py -n 4
uv run python tests/official.py
```

A check that only one company needs goes in that company's file. See the end of [hostinger.py](../src/oortia/cloud/hostinger.py).
