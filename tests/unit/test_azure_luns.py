"""Azure LUN assignment and the udev rules it drives."""

from __future__ import annotations

from tundravm._platforms.azure import assign_luns, volume_rules


def test_without_pins_the_luns_are_the_positions() -> None:
    assert assign_luns({}, ["data", "logs"]) == {"data": 0, "logs": 1}
    assert assign_luns({}, []) == {}


def test_a_pinned_volume_keeps_its_lun_wherever_the_image_lists_it() -> None:
    pinned = {"data": 0, "logs": 1}
    assert assign_luns(pinned, ["logs", "data"]) == {"logs": 1, "data": 0}
    assert assign_luns(pinned, ["cache", "data", "logs"]) == {"cache": 2, "data": 0, "logs": 1}


def test_a_new_volume_takes_the_lowest_free_lun_and_a_removed_one_frees_its_slot() -> None:
    after_removal = assign_luns({"data": 0, "logs": 1, "cache": 2}, ["logs", "cache"])
    assert after_removal == {"logs": 1, "cache": 2}
    assert assign_luns(after_removal, ["logs", "cache", "new"]) == {"logs": 1, "cache": 2, "new": 0}
    assert assign_luns({"data": 5}, ["data", "a", "b"]) == {"data": 5, "a": 0, "b": 1}


def test_the_rules_follow_lun_order_not_name_order() -> None:
    rules = volume_rules({"tundravm-cache": 2, "tundravm-data": 0, "tundravm-logs": 1})
    lines = [line for line in rules.splitlines() if line.startswith("SYMLINK==")]
    assert lines == [
        'SYMLINK=="disk/azure/data/by-lun/0", SYMLINK+="disk/by-id/azure-tundravm-data"',
        'SYMLINK=="disk/azure/data/by-lun/1", SYMLINK+="disk/by-id/azure-tundravm-logs"',
        'SYMLINK=="disk/azure/data/by-lun/2", SYMLINK+="disk/by-id/azure-tundravm-cache"',
    ]
