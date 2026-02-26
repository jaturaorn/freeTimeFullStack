import { prisma } from "@/lib/auth";
import { hash } from "bcryptjs";
import { NextResponse } from "next/server";
import z from "zod";

const registerSchema = z.object({
  name: z.string().min(2, "Name is too short"),
  email: z.string().email("Invalid email format"),
  password: z.string().min(8, "Password must be at least 8 characters"),
});

export async function POST(req: Request) {
  try {
    const body = await req.json();

    const parsedRegister = registerSchema.safeParse(body);

    if (!parsedRegister.success) {
      return null; // หรือ throw Error เพื่อบอกว่า Format ผิด
    }

    const { email, password, name } = parsedRegister.data;

    const existing = await prisma.user.findUnique({ where: { email } });
    if (existing)
      return NextResponse.json({ error: "email_taken" }, { status: 409 });

    const hashedPassword = await hash(password, 10);

    const user = await prisma.user.create({
      data: {
        email,
        passwordHash: hashedPassword,
        name,
      },
      select: { id: true, email: true, name: true },
    });
    return NextResponse.json(
      { message: "User registered successfully", user },
      { status: 201 },
    );
  } catch (error) {
    return NextResponse.json(
      { message: "Internal Server Error" },
      { status: 500 },
    );
  }
}
