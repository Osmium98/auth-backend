import {
  AdminCreateUserCommand,
  AdminSetUserPasswordCommand,
  InitiateAuthCommand,
  RespondToAuthChallengeCommand
} from "@aws-sdk/client-cognito-identity-provider";
import { cognito } from "./cognitoClient.js";

const USER_POOL_ID = process.env.COGNITO_USER_POOL_ID;
const CLIENT_ID = process.env.COGNITO_CLIENT_ID;

/* SIGN UP */
export async function signup(email, password) {
  await cognito.send(new AdminCreateUserCommand({
    UserPoolId: USER_POOL_ID,
    Username: email,
    UserAttributes: [
      { Name: "email", Value: email },
      { Name: "email_verified", Value: "true" }
    ],
    MessageAction: "SUPPRESS"
  }));

  await cognito.send(new AdminSetUserPasswordCommand({
    UserPoolId: USER_POOL_ID,
    Username: email,
    Password: password,
    Permanent: true
  }));

  return { message: "Signup successful" };
}

/* LOGIN */
export async function login(email, password) {
  const res = await cognito.send(new InitiateAuthCommand({
    AuthFlow: "USER_PASSWORD_AUTH",
    ClientId: CLIENT_ID,
    AuthParameters: {
      USERNAME: email,
      PASSWORD: password
    }
  }));

  // MFA required
  if (res.ChallengeName === "SOFTWARE_TOKEN_MFA") {
    return {
      mfaRequired: true,
      session: res.Session
    };
  }

  // No MFA
  return {
    mfaRequired: false,
    tokens: res.AuthenticationResult
  };
}

/* VALIDATE MFA DURING LOGIN */
export async function validateMfa(email, session, otp) {
  const res = await cognito.send(new RespondToAuthChallengeCommand({
    ClientId: CLIENT_ID,
    ChallengeName: "SOFTWARE_TOKEN_MFA",
    Session: session,
    ChallengeResponses: {
      USERNAME: email,
      SOFTWARE_TOKEN_MFA_CODE: otp
    }
  }));

  return res.AuthenticationResult;
}
