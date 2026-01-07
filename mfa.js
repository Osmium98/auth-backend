import {
  AssociateSoftwareTokenCommand,
  VerifySoftwareTokenCommand,
  AdminSetUserMFAPreferenceCommand,
} from "@aws-sdk/client-cognito-identity-provider";
import { cognito } from "./cognitoClient.js";

const USER_POOL_ID = process.env.COGNITO_USER_POOL_ID;
const CLIENT_ID = process.env.COGNITO_CLIENT_ID;

export async function getMfaSecret(accessToken) {
  const res = await cognito.send(
    new AssociateSoftwareTokenCommand({
      AccessToken: accessToken
    })
  );

  // Use this to generate QR in frontend
  return {
    secret: res.SecretCode
  };
}

export async function verifyMfa(accessToken, otp, username) {
  await cognito.send(
    new VerifySoftwareTokenCommand({
      AccessToken: accessToken,
      UserCode: otp
    })
  );

  // Enable MFA for user
  await cognito.send(
    new AdminSetUserMFAPreferenceCommand({
      UserPoolId: USER_POOL_ID,
      Username: username,
      SoftwareTokenMfaSettings: {
        Enabled: true,
        PreferredMfa: true
      }
    })
  );

  return { message: "MFA enabled successfully" };
}