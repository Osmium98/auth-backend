import { CognitoIdentityProviderClient } from "@aws-sdk/client-cognito-identity-provider";
import dotenv from "dotenv";

dotenv.config();

export const cognito = new CognitoIdentityProviderClient({
  region: process.env.AWS_REGION
});
