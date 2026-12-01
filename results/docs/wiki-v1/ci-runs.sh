#!/usr/bin/env bash
# ci-runs.sh: the CI runs on the 7 pushes to main from 7be087d to 183c797, and on pull request #109, with each job's
# conclusion and time, and the fuzz workflow's runs, from GitHub's API. The wiki's Testing page quotes them (#145).
#   bash results/docs/wiki-v1/ci-runs.sh > results/docs/wiki-v1/ci-runs.txt
set -euo pipefail
repo=dbabi/agent-gateway
echo "# bash results/docs/wiki-v1/ci-runs.sh, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "# gh run list -R $repo --workflow ci.yml --branch main, then gh api repos/$repo/actions/runs/<id>/jobs for each"
echo
echo "## the runs: id, commit, event, conclusion, created, updated, minutes:seconds from created to updated"
gh run list -R "$repo" --workflow ci.yml --branch main -L 20 --json databaseId,headSha,event,conclusion,createdAt,updatedAt \
  --jq '.[] | select(.createdAt >= "2026-12-01T09:27:00Z" and .createdAt <= "2026-12-01T12:30:00Z") |
    "\(.databaseId) \(.headSha[0:7]) \(.event) \(.conclusion) \(.createdAt) \(.updatedAt) " +
    ((((.updatedAt|fromdateiso8601)-(.createdAt|fromdateiso8601))/60|floor|tostring) + ":" +
    (((.updatedAt|fromdateiso8601)-(.createdAt|fromdateiso8601))%60|tostring|if length<2 then "0"+. else . end))'
echo
echo "## the fuzz workflow's runs: id, commit, event, conclusion, created (none is a schedule run yet)"
gh run list -R "$repo" --workflow fuzz.yml -L 20 --json databaseId,headSha,event,conclusion,createdAt \
  --jq '.[] | "\(.databaseId) \(.headSha[0:7]) \(.event) \(.conclusion) \(.createdAt)"'
for r in 46616583828 46619995042 46622386305 46627451437 46631278814 46635340629 46645864740 46615862521; do
  echo
  echo "## run $r: job, conclusion, seconds from its start to its end"
  gh api "repos/$repo/actions/runs/$r" --jq '"commit \(.head_sha[0:7]), event \(.event), branch \(.head_branch)"'
  gh api "repos/$repo/actions/runs/$r/jobs" --jq '.jobs[] | "\(.name)\t\(.conclusion)\t\((.completed_at|fromdateiso8601)-(.started_at|fromdateiso8601))"'
done
