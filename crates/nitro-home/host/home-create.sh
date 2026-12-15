#!/usr/bin/env bash
# A new home, one command on the operator's machine (docs/nitro-home.md,
# "Many homes on one parent"):
#
#   home-create.sh --parent <dir>          a new home, its name drawn
#   home-create.sh <name> --parent <dir>   finishes one a run began
#
# A home on the parent <dir> describes, served at https://<name>.<suffix>,
# its fragments at https://<fragment>.<name>.<suffix>. Its name is drawn at
# random (`h` and 11 base32 letters), never given: a home's name is in DNS
# and in its certificate, so in Certificate Transparency's public log, and
# none may say whose home it is. A name given is taken only for a home a
# run began (its directory, below), to finish it. Prints, on its last line, {"home": <its address>, "door": <its door>}: the
# door is what a hosted platform's "Add a private agent" asks
# (`private_home.door`, fragment docs/api.md, "A private agent").
#
# <dir>/homes.json (the operator's, never in a repo) names what every home
# on that parent shares: `ssh` ([<ssh config>, <host>]), `suffix`,
# `region`, `parent_role` (the parent's instance role, which the keys
# name), `fleet_bucket` and `counter_bucket` (each home its prefix in
# both), `fragment_tree` (a fragment tree after `cargo xtask build`, which
# renders the release), `models_from` (the deploy config whose private
# models its homes run; `models_instead`, optional, gives a slot another's
# model), `model_keys` ({<a key's name>: <its file>}), `default_plan`,
# `operators`, `inviter` (the platform's npub whose asks make accounts),
# `size` ({vcpus, memory_mib, cpu_overcommit, data_gib, scratch_gib}),
# `cid_base`, `subnet` (`a.b`: home n is on a.b.n.0/24), `env` (more
# settings for every home, such as HOME_ENGINE=none), `door` ([<fragment
# tree>, <git ref>]: the identity door's source, home-deploy.sh --door),
# `address` (the parent's public address) and `dns` ({zone, token_file}:
# a token that edits that zone's DNS, home-dns.py). A parent whose homes
# run computers (HOME_ENGINE=bridge) also names `engine` and `computers`,
# and is brought up by home-upgrade.sh before its first home. A parent
# whose homes a hosted platform's page frames names that platform's origin
# (`embedded_by`, the render's).
#
# Made for the home, each only when missing (so a run that stopped is run
# again to finish), in $NITRO_HOMES/<name> (default ~/.cache/nitro-real/homes):
#
#  1. its place on the parent: the first number n no home there holds (any
#     operator directory's home on the same ssh host), and from it a CID, a
#     tap and a /24;
#  2. its KMS key (tagged), which admins may seal with and never open, and
#     which the parent's role opens only for the home's own image (until
#     its first deploy pins one, no image);
#  3. its fleet-bucket credential: an IAM user that reaches <name>/ in the
#     fleet bucket and nothing else, and its bucket's counter (celld#30) at
#     homes/<name>/bucket in the counter bucket, behind an IAM user of its
#     own that reaches homes/<name>/ alone (the home keeps its own key's
#     wrapped form there too). The bucket's seal key, like every secret of
#     the home's own, is made in the home (docs/nitro-home.md, "Secrets");
#  4. its render conf, its launcher conf (behind the parent's SNI router:
#     no port forwarded, the PROXY protocol from the parent's address) and
#     its release (`cargo xtask home render`): home-confs.sh, which
#     home-upgrade.sh runs again for each home;
#  5. its DNS (home-dns.py): its name and its fragments' pointing at the
#     parent (their CAA is the suffix's, which names the issuer's account
#     alone: docs/nitro-issuer.md);
#  6. then its first deploy (home-deploy.sh --home): sealed, built, staged,
#     measured, pinned, started and routed;
#  7. its certificate, one for its name and its fragments' wildcard
#     (docs/nitro-issuer.md): the home asks at its first start, for a key
#     it makes and keeps; the issuer's round, which home-deploy.sh runs
#     beside the switch (nitro-issuer's issuer-sweep.sh, built here:
#     NITRO_ISSUER, default the tree's target/release/nitro-issuer),
#     answers, and the home serves it within seconds.
#
# The home's directory (owner-only) holds only what is given from outside:
# the model key and the two IAM users' keys, which go into its sealed
# bundle; nothing secret is printed or passed on a command line. Every AWS
# resource is tagged project=nitro-spike, lane=home, home=<name>.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
say() { echo "home-create: $*" >&2; }
usage="usage: home-create.sh --parent <dir> | home-create.sh <name> --parent <dir> (a home a run began)"
if [ "${1:-}" = "--parent" ]; then
    name=
    pdir=$(realpath "${2:?$usage}")
else
    name=${1:?$usage}
    [ "${2:-}" = "--parent" ] || { say "$usage"; exit 2; }
    pdir=$(realpath "${3:?$usage}")
fi
homes=${NITRO_HOMES:-$HOME/.cache/nitro-real/homes}
if [ -z "$name" ]; then
    # 55 random bits: a draw meets a home's name about never; a few draws
    # bound it
    for _ in 1 2 3 4; do
        drawn=h$(head -c 16 /dev/urandom | base32 | tr -d '=' | tr 'A-Z' 'a-z' | head -c 11)
        [ -e "$homes/$drawn" ] || { name=$drawn; break; }
    done
    [ -n "$name" ] || { say "four drawn names were all taken"; exit 1; }
    mkdir -p "$homes/$name"
    say "a new home: $name (if this run stops, finish it with: home-create.sh $name --parent $pdir)"
else
    [ -d "$homes/$name" ] || { say "$name: no home a run began has that name (a new home's name is drawn: home-create.sh --parent <dir>)"; exit 2; }
fi
[[ "$name" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]] || { say "$name: a name is a DNS label of at most 32 (a-z, 0-9, inner -)"; exit 2; }
H=$homes/$name
P=$pdir/homes.json
[ -s "$P" ] || { say "$P: the parent's homes.json"; exit 2; }
get() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print(v if isinstance(v,str) else json.dumps(v))' "$P" "$1"; }
region=$(get region)
aws() { command aws --profile "${AWS_PROFILE:-finite}" --region "$region" "$@"; }
tags_kv=(Key=project,Value=nitro-spike Key=lane,Value=home "Key=home,Value=$name")
tags_kms=(TagKey=project,TagValue=nitro-spike TagKey=lane,TagValue=home "TagKey=home,TagValue=$name")
if [ -e "$H/created" ]; then
    say "$name exists"
    cat "$H/created"
    exit 0
fi
aws sts get-caller-identity --query Account --output text > /dev/null || { say "no AWS session (aws login)"; exit 1; }
account=$(aws sts get-caller-identity --query Account --output text)
mkdir -p "$H/secrets/aws" "$H/kms" "$H/attest"

# 1. its place on the parent: chosen under a lock per parent host, so two
# creates at once never take one number, CID or tap
mkdir -p "$HOME/.cache/nitro-real/locks"
exec 7> "$HOME/.cache/nitro-real/locks/$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["ssh"][1])' "$P").alloc.lock"
flock 7 || { say "the parent's place lock"; exit 1; }
if [ ! -s "$H/alloc.json" ]; then
    python3 -I - "$homes" "$name" "$P" > "$H/alloc.json.new" <<'PY'
import glob, json, os, sys
homes, name, conf = sys.argv[1:4]
p = json.load(open(conf))
# every home on the same parent host, whichever operator directory names it
def host(d):
    try:
        return json.load(open(os.path.join(d, "homes.json")))["ssh"][1]
    except (OSError, ValueError, KeyError, IndexError):
        return None
taken = set()
for a in glob.glob(f"{homes}/*/alloc.json"):
    o = json.load(open(a))
    if o["parent"] == os.path.dirname(conf) or host(o["parent"]) == p["ssh"][1]:
        taken.add(o["n"])
n = next(i for i in range(1, 255) if i not in taken)
net = f"{p['subnet']}.{n}"
print(json.dumps({"parent": os.path.dirname(conf), "n": n, "cid": p["cid_base"] + n, "tap": f"nitroh{n}", "host_addr": f"{net}.1", "guest_addr": f"{net}.2"}, indent=1))
PY
    mv "$H/alloc.json.new" "$H/alloc.json"
fi
exec 7>&-
alloc() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$H/alloc.json" "$1"; }
say "place: n=$(alloc n), cid $(alloc cid), tap $(alloc tap)"

# 2. its key
if [ ! -s "$H/kms/key-id" ]; then
    python3 -I - "$account" "$(get parent_role)" > "$H/kms/policy.json" <<'PY'
import json, sys
account, role = sys.argv[1:3]
print(json.dumps({"Version": "2012-10-17", "Statement": [
    {"Sid": "AdministerAndSealButNeverOpen", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
     "Action": ["kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*", "kms:Disable*", "kms:Get*", "kms:Delete*",
                "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:Encrypt"], "Resource": "*"},
    # no image's PCR0 is 96 f's: nothing opens it until the first deploy
    # pins the home's own image (pin-pcr0.sh)
    {"Sid": "ReleaseOnlyToTheHomeImage", "Effect": "Allow", "Principal": {"AWS": role},
     "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
     "Condition": {"StringEqualsIgnoreCase": {"kms:RecipientAttestation:PCR0": ["f" * 96]}}}]}, indent=1))
PY
    aws kms create-key --description "nitro-spike: home $name" --policy "file://$H/kms/policy.json" --tags "${tags_kms[@]}" \
        --query KeyMetadata.KeyId --output text > "$H/kms/key-id.new"
    mv "$H/kms/key-id.new" "$H/kms/key-id"
    say "its key made"
fi

# 3. its bucket's credentials and seal
fleet=$(get fleet_bucket) counter=$(get counter_bucket)
user() { # <user> <policy json>: the user, its one policy, an access key once
    local u=$1 doc=$2 out=$3
    aws iam get-user --user-name "$u" > /dev/null 2>&1 || aws iam create-user --user-name "$u" --tags "${tags_kv[@]}" > /dev/null
    aws iam put-user-policy --user-name "$u" --policy-name its-prefix-only --policy-document "$doc"
    if [ ! -s "$out" ]; then
        aws iam create-access-key --user-name "$u" --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text > "$out.new"
        mv "$out.new" "$out"
    fi
}
fleet_doc=$(python3 -I -c 'import json,sys; b,n=sys.argv[1:3]; print(json.dumps({"Version":"2012-10-17","Statement":[
 {"Sid":"ItsPrefixListed","Effect":"Allow","Action":"s3:ListBucket","Resource":f"arn:aws:s3:::{b}","Condition":{"StringLike":{"s3:prefix":[f"{n}/*"]}}},
 {"Sid":"WhereItIs","Effect":"Allow","Action":"s3:GetBucketLocation","Resource":f"arn:aws:s3:::{b}"},
 {"Sid":"ItsPrefix","Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject","s3:AbortMultipartUpload","s3:ListMultipartUploadParts"],"Resource":f"arn:aws:s3:::{b}/{n}/*"}]}))' "$fleet" "$name")
counter_doc=$(python3 -I -c 'import json,sys; b,n=sys.argv[1:3]; print(json.dumps({"Version":"2012-10-17","Statement":[
 {"Sid":"ItsCounterListed","Effect":"Allow","Action":"s3:ListBucket","Resource":f"arn:aws:s3:::{b}","Condition":{"StringLike":{"s3:prefix":[f"homes/{n}/*"]}}},
 {"Sid":"ItsCounter","Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":f"arn:aws:s3:::{b}/homes/{n}/*"}]}))' "$counter" "$name")
user "nitro-home-$name-fleet" "$fleet_doc" "$H/secrets/aws/fleet-key"
user "nitro-home-$name-counter" "$counter_doc" "$H/secrets/aws/counter-key"
read -r id secret < "$H/secrets/aws/fleet-key"
printf '%s' "$id" > "$H/secrets/aws/access-key-id"
printf '%s' "$secret" > "$H/secrets/aws/secret-access-key"
if [ ! -s "$H/secrets/bucket-counter.json" ]; then
    python3 -I - "$H/secrets/aws/counter-key" "$counter" "$name" "$region" > "$H/secrets/bucket-counter.json.new" <<'PY'
import json, sys
keyfile, bucket, name, region = sys.argv[1:5]
kid, ksecret = open(keyfile).read().split()
print(json.dumps({"bucket": f"s3://{bucket}", "name": f"homes/{name}/bucket", "region": region, "access_key_id": kid, "secret_access_key": ksecret}))
PY
    mv "$H/secrets/bucket-counter.json.new" "$H/secrets/bucket-counter.json"
fi
say "its buckets' credentials made"

# 4. its confs and release (home-confs.sh, which home-upgrade.sh runs
# again for each home before its deploy)
"$here/home-confs.sh" "$name" --parent "$pdir"
host=$name.$(get suffix)

# 5. its DNS
"$here/home-dns.py" "$P" point "$host" >&2

# 6. its first deploy (a wildcard home's certificate is answered during it)
door=$(python3 -I -c 'import json,sys; print(*json.load(open(sys.argv[1]))["door"])' "$P")
NITRO_HOME_DIR=$H "$here/home-deploy.sh" --home "$name" --door $door

# 7. its certificate, answered by the issuer's round during the deploy
for _ in $(seq 60); do curl -s -o /dev/null -m 10 "https://$host/" && break; sleep 1; done
curl -s -o /dev/null -m 10 "https://$host/" || { say "https://$host/ does not answer with a valid certificate"; exit 1; }
python3 -I -c 'import json,sys; h=sys.argv[1]; print(json.dumps({"home": f"https://{h}", "door": f"https://{h}/__door"}))' "$host" > "$H/created"
cat "$H/created"
