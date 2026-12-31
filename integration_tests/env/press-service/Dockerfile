# The press of the private card format for the integration stack: press-service's Node adapter behind its real HTTP layer, plus the stack-only
# /test/trust and /test/mint routes (server.ts in this directory). It is the press the wallet service's card key resolver reads through PRESS_URL,
# so a card_migration for a card minted by the `mintPrivateCard` fixture can be accepted. The legacy press (env/press) is separate and unchanged.
#
# Build context is the repo root. Node 24 is what press-core targets (its engines field); press-service installs and runs under 22 as well.
# press-core and press-service are separate npm packages (package-lock.json); card-verifier has no dependencies of its own (its harness reads
# press-service and press-core source). tsx (a press-core devDependency) runs the TypeScript directly, as the packages' own tests do through vitest.
FROM node:24

WORKDIR /repo/press-core
COPY press-core/package.json press-core/package-lock.json press-core/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY press-core/ ./

WORKDIR /repo/press-service
COPY press-service/package.json press-service/package-lock.json press-service/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY press-service/ ./

COPY card-verifier/ /repo/card-verifier/
COPY integration_tests/env/press-service/server.ts /repo/integration_tests/env/press-service/server.ts

ENV PORT=3000
EXPOSE 3000
CMD ["/repo/press-core/node_modules/.bin/tsx", "/repo/integration_tests/env/press-service/server.ts"]
