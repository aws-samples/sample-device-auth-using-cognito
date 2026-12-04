import { getDeviceAuthService } from '../container';
import { createAuthorizeHandler } from './user-decision';

export const handler = createAuthorizeHandler(getDeviceAuthService);
