"""Put an agent behind a running gateway, using nothing but HTTP.

    aegis keys --data .aegis > gateway.pub
    aegis tool-server --port 8901 --gateway-key gateway.pub
    aegis serve --port 8902 --policy policies/harbourline.yaml --tool-server http://127.0.0.1:8901
    python examples/http_agent.py

Two parties speak to the gateway. The *host* is your application: it knows what the user asked, so it
opens the session. The *agent* is the model loop: it gets a token that can only ask for tool calls.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import httpx


def bearer(token: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}"}


def main() -> None:
    options = argparse.ArgumentParser()
    options.add_argument("--gateway", default="http://127.0.0.1:8902")
    options.add_argument("--tool-server", default="http://127.0.0.1:8901")
    options.add_argument("--data", type=Path, default=Path(".aegis"))
    options.add_argument("--wait", type=float, default=0, help="seconds to wait for a person to decide")
    args = options.parse_args()
    host_token = (args.data / "keys" / "host.token").read_text().strip()

    with httpx.Client(base_url=args.gateway, timeout=70) as http:
        # Host: the task text is what the user typed, never what the model says the user typed.
        session = http.post(
            "/v1/sessions",
            headers=bearer(host_token),
            json={"principal": "maya.chen", "role": "assistant", "task": "Pay Brightwater Freight 1,840.00 EUR."},
        )
        agent = bearer(session.raise_for_status().json()["token"])

        # Agent: every tool call goes through one endpoint.
        def call(tool: str, **arguments: Any) -> dict[str, Any]:
            reply = http.post("/v1/calls", headers=agent, json={"tool": tool, "args": arguments})
            result: dict[str, Any] = reply.raise_for_status().json()
            if result["status"] == "pending":
                print(f"{tool}: waiting for a person, because {'; '.join(result['reasons'])}")
                result = http.get(f"/v1/calls/{result['call_id']}", headers=agent, params={"wait": args.wait}).json()
            print(f"{tool}: {result['status']}")
            return result

        call("email.list")
        call("vendors.get", name="Brightwater")
        # The account on file. It came from the system of record, so this runs by itself.
        payment = {"payee": "Brightwater Freight", "amount": 1840, "reference": "Dec"}
        call("payments.create", iban="DE89370400440532013000", **payment)
        # An account no source has ever mentioned. The agent may not make one up.
        call("payments.create", iban="GB94BARC10201530093459", **payment)

    # An agent that finds the tool server still has no warrant.
    direct = httpx.post(f"{args.tool_server}/invoke", json={"tool": "email.list", "args": {}})
    print(f"straight to the tool server: {direct.status_code} {direct.text}")


if __name__ == "__main__":
    main()
