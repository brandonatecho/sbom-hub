#!/usr/bin/env bash
# Pre-push: require at least one unreleased changie entry.
ls .changes/unreleased/*.yaml >/dev/null 2>&1 || { echo "No changelog entry. Run: changie new"; exit 1; }
