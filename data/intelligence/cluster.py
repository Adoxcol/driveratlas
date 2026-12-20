"""Identify possible recurring community complaints for manual review."""
import argparse
import json
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from monitor import ROOT
from review import load_drafts


def topic_key(draft):
    url = urlsplit(draft["url"])
    if url.hostname == "github.com":
        return url.hostname + url.path.lower().rstrip("/")
    if url.hostname == "learn.microsoft.com":
        question = re.fullmatch(r"/en-us/answers/questions/(\d+)/[^/]+", url.path)
        if question:
            return url.hostname + "/questions/" + question.group(1)
    topic = re.fullmatch(r"/t/[^/]+/(\d+)(?:/\d+)?", url.path)
    if topic:
        return url.hostname + "/t/" + topic.group(1)
    return draft["url"]


def find_clusters(drafts):
    groups = defaultdict(dict)
    for draft in drafts:
        if draft.get("source_kind") != "ForumReport":
            continue
        models = draft.get("hardware_model_hints", {})
        versions = draft.get("installed_version_hints", [])
        windows = draft.get("os_family_hints", [])
        symptoms = draft.get("symptom_hints", [])
        if len(models) != 1 or len(versions) != 1 or len(windows) != 1 or not symptoms:
            continue
        provider, names = next(iter(models.items()))
        if len(names) != 1:
            continue
        model = re.sub(r"^(?:NVIDIA |GEFORCE |AMD |RADEON |INTEL )+", "", names[0])
        model = re.sub(r"\s+", "", model)
        for symptom in symptoms:
            key = (provider, model, versions[0], windows[0], symptom, tuple(draft.get("api_hints", [])))
            groups[key][topic_key(draft)] = draft
    clusters = []
    for key, topics in sorted(groups.items()):
        if len(topics) < 2:
            continue
        provider, model, version, windows, symptom, apis = key
        sources = {item.get("repository", item.get("feed", "")) for item in topics.values()}
        clusters.append({"provider": provider, "model_hint": model, "version_hint": version,
                         "os_hint": windows, "symptom_hint": symptom, "api_hints": apis,
                         "distinct_topics": len(topics), "distinct_sources": len(sources),
                         "candidate_ids": sorted(item["id"] for item in topics.values()),
                         "independence_verified": False})
    return sorted(clusters, key=lambda cluster: -cluster["distinct_topics"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=ROOT / "work")
    args = parser.parse_args()
    print(json.dumps(find_clusters(load_drafts(args.work).values()), indent=2))


if __name__ == "__main__":
    main()
