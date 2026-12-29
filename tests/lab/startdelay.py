import json
import sys
from datetime import datetime

# seconds from the start of a run to the moment the wall was on and tested, from its record
rows = [json.loads(line) for line in open(sys.argv[1])]
times = {row["event"]: row["time"] for row in rows if row["event"] in ("start", "ready")}
parse = lambda text: datetime.fromisoformat(text.replace("Z", "+00:00"))
print(round((parse(times["ready"]) - parse(times["start"])).total_seconds(), 3))
