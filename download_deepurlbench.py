"""Download DeepURLBench's URL-only Parquet shards into the local training folder."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import shutil
from urllib.request import Request, urlopen

API_URL = "https://api.github.com/repos/deepinstinct-algo/DeepURLBench/contents/urls_without_dns?ref=main"
USER_AGENT = "MalScope-dataset-downloader/1.0"


def fetch_manifest():
    request = Request(API_URL, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=30) as response:
        entries = json.load(response)
    return [entry for entry in entries if entry["type"] == "file" and entry["name"].endswith(".parquet")]


def download_one(entry, destination):
    output = destination / entry["name"]
    if output.exists() and output.stat().st_size == entry["size"]:
        return entry["name"], "cached", entry["size"]

    partial = output.with_suffix(output.suffix + ".part")
    request = Request(entry["download_url"], headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(request, timeout=120) as response, partial.open("wb") as target:
            shutil.copyfileobj(response, target)
        if partial.stat().st_size != entry["size"]:
            raise IOError(f"Unexpected file size for {entry['name']}")
        partial.replace(output)
    except Exception:
        partial.unlink(missing_ok=True)
        raise
    return entry["name"], "downloaded", entry["size"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        default="data/training/deepurlbench/urls_without_dns",
        help="Where to save the 1.1 GB URL-only dataset",
    )
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    destination = Path(args.output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    entries = fetch_manifest()
    expected_bytes = sum(entry["size"] for entry in entries)
    free_bytes = shutil.disk_usage(destination).free
    if free_bytes < expected_bytes:
        raise OSError(f"Need {expected_bytes:,} free bytes; only {free_bytes:,} available")

    completed_bytes = 0
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = [pool.submit(download_one, entry, destination) for entry in entries]
        for future in as_completed(futures):
            name, status, size = future.result()
            completed_bytes += size
            print(f"{status}: {name} ({completed_bytes:,}/{expected_bytes:,} bytes)", flush=True)

    print(f"Complete: {len(entries)} shards, {expected_bytes:,} bytes in {destination}")


if __name__ == "__main__":
    main()
