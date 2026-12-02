/**
 * Zentri.me Verify (KyVerify) MV3 background entrypoint (Chrome, Edge, desktop Firefox).
 */

import { getExtensionApi } from "./api.js";
import { KyVerifyController } from "./controller.js";

const api = getExtensionApi();
const controller = new KyVerifyController(api);
controller.registerListeners();
void controller.init();
