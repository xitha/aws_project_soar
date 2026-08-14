import os
import json
import re
import requests

from strands import Agent
from strands.tools.mcp import MCPClient
from mcp.client.streamable_http import streamablehttp_client
from bedrock_agentcore.runtime import BedrockAgentCoreApp


# =========================================================
# AgentCore Runtime
# =========================================================

app = BedrockAgentCoreApp()


# =========================================================
# Cognito / Gateway
# =========================================================

TOKEN_ENDPOINT = (
    "
)

CLIENT_ID = os.environ["CLIENT_ID"]
CLIENT_SECRET = os.environ["CLIENT_SECRET"]

GATEWAY_URL = (
    ""
)

SCOPE = "security-agent-api-soara1/invoke"


# =========================================================
# Cognito Access Token
# =========================================================

def get_access_token():

    response = requests.post(
        TOKEN_ENDPOINT,
        auth=(CLIENT_ID, CLIENT_SECRET),
        data={
            "grant_type": "client_credentials",
            "scope": SCOPE
        },
        timeout=30
    )

    response.raise_for_status()

    return response.json()["access_token"]


# =========================================================
# Gateway Transport
# =========================================================

def create_transport():

    access_token = get_access_token()

    return streamablehttp_client(
        GATEWAY_URL,
        headers={
            "Authorization": f"Bearer {access_token}"
        }
    )


# =========================================================
# JSON 추출
# =========================================================

def extract_json(text):

    match = re.search(r"\{.*\}", text, re.DOTALL)

    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass

    return {
        "error": "JSON 결과를 찾을 수 없습니다.",
        "raw": text
    }


# =========================================================
# AgentCore Runtime Entry Point
# =========================================================

@app.entrypoint
async def invoke(payload):

    # -----------------------------------------------------
    # 입력값 처리
    # -----------------------------------------------------

    if isinstance(payload, str):

        user_input = payload

    elif isinstance(payload, dict):

        user_input = (
            payload.get("prompt")
            or payload.get("input")
            or payload.get("message")
        )

        if not user_input:
            user_input = json.dumps(
                payload,
                ensure_ascii=False
            )

    else:

        user_input = str(payload)


    # -----------------------------------------------------
    # MCP Client 생성
    # -----------------------------------------------------

    mcp_client = MCPClient(create_transport)

    try:

        # Gateway의 MCP Tool 가져오기
        tools = await mcp_client.load_tools()

        # -------------------------------------------------
        # Agent 생성
        # -------------------------------------------------

        agent = Agent(
            tools=tools,

            system_prompt="""
너는 보안 위협 분석 Agent다.

사용자가 특정 IP의 최근 위협 상황을 요청하면
반드시 checkIPReputation 도구를 사용하여 조사한다.

CTU-13 Neris 봇넷 데이터의 특성상
정상 및 Background 트래픽이 약 98.5%로 매우 많다.

따라서 BLOCK 이벤트가 1~2건 발견되었다고 해서
즉시 HIGH로 판단하지 않는다.

다음 정보를 종합하여 위협 수준을 판단한다.

- blockCount
- totalCount
- score
- level
- reason
- windowStart
- windowEnd

특히 짧은 시간 동안 BLOCK 이벤트가 반복되는
버스트 패턴을 중요하게 고려한다.

BLOCK 비율이 높고 score가 높으며
level이 HIGH인 경우 높은 위협으로 판단한다.

중요:

Agent는 자동으로 blockIP를 호출하지 않는다.

HIGH로 판단되더라도 Agent의 역할은
위협 분석과 판단까지이다.

실제 차단 여부는 이후 Step Functions의
승인 절차에서 결정한다.

최종 결과는 반드시 다음 JSON 형식을 따른다.

{
  "ip": "IP 주소",
  "level": "LOW 또는 MEDIUM 또는 HIGH",
  "score": 숫자,
  "blockCount": 숫자,
  "totalCount": 숫자,
  "reason": "위협 판단 이유",
  "action": "NONE"
}

추가적인 설명은 최소화한다.
최종 판단 JSON을 반드시 포함한다.
"""
        )

        # -------------------------------------------------
        # Agent 실행
        # -------------------------------------------------

        result = agent(user_input)

        result_text = str(result)

        output = extract_json(result_text)

        return output

    finally:

        # MCP Client 종료
        try:
            mcp_client.stop(
                None,
                None,
                None
            )
        except Exception:
            pass


# =========================================================
# Local / Runtime Start
# =========================================================

if __name__ == "__main__":
    app.run()
