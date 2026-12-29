import type { IncomingMessage, ServerResponse } from "node:http";
import { sendError } from "../utils/http.js";
import { getObliviousTarget } from "../utils/oblivious_targets.js";
import {
  applyOhttpCors,
  BodyTooLargeError,
  getOhttpGuardConfig,
  readCappedBody,
  readCappedResponse,
  takeOhttpRateLimitToken,
} from "../utils/ohttp_guard.js";

/** Sends an error and closes the connection, so the rest of the request body is never read. */
function rejectAndClose(req: IncomingMessage, res: ServerResponse, status: number, error: string, message: string): void {
  res.writeHead(status, { "Content-Type": "application/json", Connection: "close" });
  res.end(JSON.stringify({ error, message }), () => {
    if (!req.complete) req.destroy();
  });
}

export async function handleOhttpForward(
  req: IncomingMessage,
  res: ServerResponse,
  params: Record<string, string>
): Promise<void> {
  // CORS headers go on every response from this route (errors included), so
  // an allowlisted page can read why a request failed (relay.md, browser clients).
  applyOhttpCors(req, res);

  const retryAfter = takeOhttpRateLimitToken(req);
  if (retryAfter > 0) {
    res.setHeader("Retry-After", String(retryAfter));
    rejectAndClose(req, res, 429, "RATE_LIMITED", "Too many requests");
    return;
  }

  const targetId = params["target_id"];
  if (!targetId) {
    sendError(res, 404, "NOT_FOUND", "target_id is required");
    return;
  }

  const target = getObliviousTarget(targetId);
  if (!target) {
    sendError(res, 404, "NOT_FOUND", `Unknown target_id: ${targetId}`);
    return;
  }

  const { maxBodyBytes } = getOhttpGuardConfig();
  let body: Buffer;
  try {
    body = await readCappedBody(req, maxBodyBytes);
  } catch (err) {
    if (err instanceof BodyTooLargeError) {
      rejectAndClose(req, res, 413, "PAYLOAD_TOO_LARGE", `Body exceeds ${err.limit} bytes`);
      return;
    }
    throw err;
  }
  const contentType = req.headers["content-type"] ?? "application/octet-stream";

  let upstreamResponse: Response;
  try {
    upstreamResponse = await fetch(target.ohttp_gateway_url, {
      method: "POST",
      headers: { "content-type": contentType },
      body: body.length > 0 ? new Uint8Array(body) : undefined,
    });
  } catch (err) {
    console.error(`Oblivious-forwarding fetch failed for target_id ${targetId}:`, err);
    sendError(res, 502, "GATEWAY_UNREACHABLE", "Destination gateway unreachable");
    return;
  }

  const upstreamBody = await readCappedResponse(upstreamResponse, maxBodyBytes);
  if (upstreamBody === null) {
    console.error(`Oblivious-forwarding response from target_id ${targetId} exceeded ${maxBodyBytes} bytes`);
    sendError(res, 502, "GATEWAY_RESPONSE_TOO_LARGE", "Destination gateway response too large");
    return;
  }
  const upstreamContentType = upstreamResponse.headers.get("content-type");
  const headers: Record<string, string> = {};
  if (upstreamContentType) headers["content-type"] = upstreamContentType;

  res.writeHead(upstreamResponse.status, headers);
  res.end(upstreamBody);
}
