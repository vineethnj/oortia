"""AWS list prices for Northern Virginia, read from AWS's price files on 29 December 2026.

Used only for estimates, which are always labelled as estimates. Other regions cost a little more.
"""

GB_MONTH = {"gp3": 0.08, "gp2": 0.10, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015, "standard": 0.05}
PUBLIC_IP_MONTH = 0.005 * 730  # $0.005 an hour

NOTE = "estimate from AWS list prices in Northern Virginia"


def disk_month(volume: dict) -> float:
    return round(volume.get("Size", 0) * GB_MONTH.get(volume.get("VolumeType", "gp3"), 0.08), 2)


#: Lambda runtime -> the day AWS stops patching it. Source: AWS Lambda runtime support policy,
#: read on 29 December 2026.
RUNTIME_ENDS = {
    "dotnet8": "2026-11-10", "python3.10": "2026-10-31", "provided.al2": "2026-07-31", "nodejs20.x": "2026-04-30",
    "ruby3.2": "2026-03-31", "python3.9": "2025-12-15", "nodejs18.x": "2025-09-01", "dotnet6": "2024-12-20",
    "python3.8": "2024-10-14", "nodejs16.x": "2024-06-12", "java8": "2024-01-08", "go1.x": "2024-01-08",
    "provided": "2024-01-08", "ruby2.7": "2023-12-07", "nodejs14.x": "2023-12-04", "python3.7": "2023-12-04",
    "dotnetcore3.1": "2023-04-03", "nodejs12.x": "2023-03-31", "python3.6": "2022-07-18", "dotnetcore2.1": "2022-01-05",
    "nodejs10.x": "2021-07-30", "ruby2.5": "2021-07-30", "python2.7": "2021-07-15", "nodejs8.10": "2020-03-06",
    "ruby3.3": "2027-03-31", "nodejs22.x": "2027-05-30", "python3.11": "2027-06-30", "java17": "2027-06-30",
    "java11": "2027-06-30", "java8.al2": "2027-06-30",
}  # fmt: skip
