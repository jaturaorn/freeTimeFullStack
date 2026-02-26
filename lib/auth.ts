import { PrismaClient } from "@prisma/client/extension";
import { compare } from "bcryptjs";
import { NextAuthOptions } from "next-auth";
import CredentialsProvider from "next-auth/providers/credentials";
import { z } from "zod";

const globalForPrisma = global as unknown as { prisma: PrismaClient };
export const prisma =
  globalForPrisma.prisma ||
  new PrismaClient({
    log:
      process.env.NODE_ENV === "development"
        ? ["query", "error", "warn"]
        : ["error"],
  });
if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = prisma;

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
});

export const authOptions: NextAuthOptions = {
  providers: [
    CredentialsProvider({
      name: "Credentials",
      credentials: {
        email: { label: "Email", type: "email" },
        password: { label: "Password", type: "password" },
      },
      async authorize(credentials) {
        // [LOGIC ZONE] 👈 หน้าที่ของคุณ:
        // 1. ใช้ Zod ตรวจสอบ credentials
        const parsedCredentials = loginSchema.safeParse(credentials);

        if (!parsedCredentials.success) {
          return null; // หรือ throw Error เพื่อบอกว่า Format ผิด
        }

        const { email, password } = parsedCredentials.data;
        // 2. ใช้ Prisma หา User ใน DB
        const user = await prisma.user.findUnique({
          where: { email: email },
          select: {
            id: true,
            email: true,
            passwordHash: true,
            name: true,
          },
          //   select: {
          //     id: true,
          //     email: true,
          //     name: true,
          //     passwordHash: true,
          //     role: true,
          //     isVerified: true,
          //     isPartner: true,
          //     isStudio: true,
          //   },
        });
        // 3. เช็ค Password (แนะนำใช้ bcrypt)
        if (!user || !user.passwordHash) return null;

        const isPasswordOk = await compare(password, user.passwordHash);
        if (!isPasswordOk) return null;
        // 4. คืนค่า User object ออกไป
        return {
          id: user.id,
          email: user.email,
          name: user.name,
        };
      },
    }),
  ],
};
