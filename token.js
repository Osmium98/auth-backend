import { InitiateAuthCommand } from "@aws-sdk/client-cognito-identity-provider";
import { cognito } from "./cognitoClient.js";

const CLIENT_ID = process.env.COGNITO_CLIENT_ID;

export async function refreshAccessToken(refreshToken) {
  const res = await cognito.send(new InitiateAuthCommand({
    AuthFlow: "REFRESH_TOKEN_AUTH",
    ClientId: CLIENT_ID,
    AuthParameters: {
      REFRESH_TOKEN: refreshToken
    }
  }));

  return res.AuthenticationResult;
}
