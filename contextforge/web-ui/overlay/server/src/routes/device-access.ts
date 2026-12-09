import type { FastifyInstance, FastifyReply, FastifyRequest, HookHandlerDoneFunction } from "fastify";
import { config } from "../config.js";

const methods: Record<string, string[]> = {
  policy: ["GET", "PUT"],
  bindings: ["GET", "PUT", "DELETE"],
  lan: ["GET", "POST"],
  audit: ["GET"],
  "http-audit": ["GET"],
};

function protectWrite(request: FastifyRequest, reply: FastifyReply, done: HookHandlerDoneFunction) {
  if (request.method === "GET") return done();
  if (!config.publicOrigin || request.headers.origin !== config.publicOrigin) {
    void reply.code(403).send({ error: "cross_site_request_forbidden" });
    return;
  }
  request.server.csrfProtection(request, reply, done);
}

export default async function deviceAccess(fastify: FastifyInstance) {
  fastify.route<{ Params: { resource: string }; Querystring: { transport?: unknown } }>({
    method: ["GET", "PUT", "POST", "DELETE"],
    url: "/api/device/:resource",
    preHandler: [fastify.sessionAuth, protectWrite],
    async handler(request, reply) {
      reply.header("Cache-Control", "no-store");
      const { resource } = request.params;
      const allowed = Object.hasOwn(methods, resource) ? methods[resource] : undefined;
      if (!allowed?.includes(request.method)) {
        return reply.code(404).send({ error: "device_operation_unavailable" });
      }
      const target = new URL("http://127.0.0.1:9083/api/" + resource);
      const transport = request.query.transport;
      if (resource === "http-audit" && transport !== undefined) {
        if (transport !== "cloud" && transport !== "lan") {
          return reply.code(400).send({ error: "unknown_http_transport" });
        }
        target.searchParams.set("transport", transport);
      }
      try {
        const response = await fetch(target, {
          method: request.method,
          headers: {
            Authorization: "Bearer " + request.session!.bearerToken,
            ...(request.body ? { "Content-Type": "application/json" } : {}),
          },
          body: request.body ? JSON.stringify(request.body) : undefined,
          redirect: "error",
          signal: AbortSignal.timeout(8000),
        });
        if (response.status === 204) return reply.code(204).send();
        if (!response.ok) {
          const message = (await response.text()).trim();
          return reply.code(response.status).send({ error: "device_request_failed", message });
        }
        return reply.send(await response.json());
      } catch {
        return reply.code(502).send({ error: "device_unavailable" });
      }
    },
  });
}
