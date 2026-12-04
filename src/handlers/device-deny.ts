import { getDeviceAuthService } from '../container';
import { createDenyHandler } from './user-decision';

export const handler = createDenyHandler(getDeviceAuthService);
