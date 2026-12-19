// Hands video work to Cloud Tasks, which sends each job to the video signer as
// one request and holds it open until the job is done. Cloud Run scales on open
// requests, so this is what lets several videos run at once.

import type { VideoQueue } from "./config.js";
import type { GoogleIdentity } from "./google.js";

/** Adds a job for `/jobs/<route>`. Resolves once it is queued, not done. */
export type AddTask = (route: string, job: object) => Promise<void>;

const TASKS_API = "https://cloudtasks.googleapis.com/v2";
const TIMEOUT_MS = 10_000;
/** How long one attempt may take. Past a job's own deadline, so the job ends first. */
const DISPATCH_DEADLINE = "900s";

export function cloudTasks({ queue, signerUrl, caller }: VideoQueue, google: GoogleIdentity): AddTask {
  return async (route, job) => {
    const response = await fetch(`${TASKS_API}/${queue}/tasks`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${await google.accessToken()}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        task: {
          dispatchDeadline: DISPATCH_DEADLINE,
          httpRequest: {
            url: `${signerUrl}/jobs/${route}`,
            httpMethod: "POST",
            headers: { "Content-Type": "application/json" },
            body: Buffer.from(JSON.stringify(job)).toString("base64"),
            // Cloud Run accepts only the service's own URL as the audience.
            oidcToken: { serviceAccountEmail: caller, audience: signerUrl },
          },
        },
      }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!response.ok) {
      throw new Error(`Cloud Tasks returned ${response.status}: ${(await response.text()).slice(0, 500)}`);
    }
  };
}
