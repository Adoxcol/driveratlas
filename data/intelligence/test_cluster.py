import unittest

from cluster import find_clusters


class ClusterTests(unittest.TestCase):
    def test_duplicate_topics_and_different_versions(self):
        base = {"source_kind": "ForumReport", "hardware_model_hints": {"Amd": ["RADEON RX 7900 XTX"]},
                "installed_version_hints": ["32.0.1.2"], "os_family_hints": ["Windows11"], "symptom_hints": ["DeviceLost"]}
        one = dict(base, id="one", url="https://forums.developer.nvidia.com/t/issue/123", feed="forum")
        duplicate = dict(one, id="duplicate", url="https://forums.developer.nvidia.com/t/renamed/123/2")
        other = dict(base, id="other", url="https://github.com/godotengine/godot/issues/42", repository="godotengine/godot")
        different = dict(other, id="different", url="https://github.com/godotengine/godot/issues/43", installed_version_hints=["32.0.1.3"])
        self.assertEqual(find_clusters([one, duplicate]), [])
        clusters = find_clusters([one, duplicate, other, different])
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["distinct_topics"], 2)
        self.assertEqual(clusters[0]["distinct_sources"], 2)
        self.assertFalse(clusters[0]["independence_verified"])
