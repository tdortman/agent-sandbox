{ pkgs }:
{
  # Python helpers over one node whose policyd runs the stub.
  helpers = ''
    ANSWERS_QUEUED = []

    def init_dialog_answers(node):
        node.succeed("install -d -o sandbox -m 0755 /tmp/dialog-answers && install -o sandbox -m 0644 /dev/null /tmp/dialog-stub.log")

    def reply(action, scope="once", **values):
        return {"action": action, "scope": scope, "values": values}

    def queue_answer(node, match, *replies):
        ANSWERS_QUEUED.append(match)
        answer = json.dumps({"match": match, "replies": replies})
        node.succeed(f"printf %s {shlex.quote(answer)} > /tmp/dialog-answers/{len(ANSWERS_QUEUED):04}.json")

    def dialog_count(node, match):
        return int(node.succeed(f"grep -F -v ' verdict ' /tmp/dialog-stub.log | grep -F -c -e {shlex.quote(match)} || true").strip())
  '';

  # Stands in for the qt dialog and answers from /tmp/dialog-answers. It logs
  # the review request under its own pid, takes the first queued answer whose
  # `match` is part of that request and writes its replies in turn until the
  # UI accepts one. A request with no queued answer is left unanswered.
  stub = pkgs.writeScript "agent-sandbox-vm-dialog-answer" ''
    #!${pkgs.python3}/bin/python3
    import glob, json, os, sys, time

    line = sys.stdin.readline().rstrip("\n")
    request = json.loads(line)

    def log(text):
        with open("/tmp/dialog-stub.log", "a") as out:
            out.write(f"{os.getpid()} {text}\n")

    answer = None
    for path in sorted(glob.glob("/tmp/dialog-answers/*.json")):
        with open(path) as queued:
            candidate = json.load(queued)
        if candidate["match"] in line:
            os.rename(path, path + ".used")
            answer = candidate
            break
    log(line)
    if answer is None:
        time.sleep(3600)
        sys.exit(1)

    for reply in answer["replies"]:
        if "exit" in reply:
            sys.exit(reply["exit"])
        if "raw" in reply:
            print(reply["raw"], flush=True)
        else:
            values = {field["id"]: field["value"] for field in request["fields"]}
            values.update(reply.get("values", {}))
            print(json.dumps({"action": reply["action"], "scope": reply["scope"], "values": values}), flush=True)
        verdict = sys.stdin.readline()
        if not verdict:
            sys.exit(1)
        log("verdict " + verdict.strip())
        if json.loads(verdict)["valid"]:
            sys.exit(reply.get("then_exit", 0))
  '';
}
