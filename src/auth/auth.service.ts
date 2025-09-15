import {
  Injectable,
  UnauthorizedException,
  BadRequestException,
  NotFoundException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { UserService } from '@users/user.service';
import { LoginDto, RegisterDto, RegistrationOTPDto } from '@users/dto/auth.dto';
import { EmailService } from '@/email/email.service';
import { OTPService } from '@/email/otp.service';

@Injectable()
export class AuthService {
  constructor(
    private userService: UserService,
    private jwtService: JwtService,
    private emailService: EmailService,
    private otpService: OTPService,
  ) {}

  /**
   * Validate user credentials
   * @param usernameOrEmail - Username or email
   * @param password - User password
   * @returns User object without password or null
   */
  async validateUser(usernameOrEmail: string, password: string): Promise<any> {
    const user = await this.userService.findByUsernameOrEmail(usernameOrEmail);
    if (
      user &&
      (await this.userService.comparePassword(password, user.password))
    ) {
      const { password: _, ...result } = user.toObject();
      return result;
    }
    return null;
  }

  /**
   * Login user
   * @param loginDto - Login credentials
   * @returns Access token and user data
   */
  async login(loginDto: LoginDto) {
    const user = await this.validateUser(
      loginDto.usernameOrEmail,
      loginDto.password,
    );

    if (!user) {
      throw new UnauthorizedException('Invalid username/email or password');
    }

    // Check if user account is active
    if (!user.isActive) {
      // Automatically send OTP for inactive account (same as registration)
      try {
        const otp = await this.emailService.sendRegistrationOTP(
          user.email,
          user.username,
        );

        // Store OTP in database with 2-minute expiry
        await this.otpService.storeOTP(user.uuid, otp, 2, 'registration');
      } catch (otpError) {
        console.error('Failed to send OTP for inactive account:', otpError);
      }

      // Return user data instead of throwing error - let client handle redirect
      return {
        success: true,
        message: 'Verification required. OTP sent to email.',
        data: {
          accessToken: null, // No token for inactive users
          user: {
            uuid: user.uuid,
            username: user.username,
            email: user.email,
            isActive: user.isActive,
            otpVerifiedAt: user.otpVerifiedAt?.toISOString(),
            createdAt: user.createdAt.toISOString(),
            updatedAt: user.updatedAt.toISOString(),
          },
          requiresVerification: true,
        },
      };
    }

    const payload = { email: user.email, sub: user.uuid };
    return {
      success: true,
      message: 'Login successful',
      data: {
        accessToken: this.jwtService.sign(payload),
        user: {
          uuid: user.uuid,
          username: user.username,
          email: user.email,
          isActive: user.isActive,
          otpVerifiedAt: user.otpVerifiedAt?.toISOString(),
          createdAt: user.createdAt.toISOString(),
          updatedAt: user.updatedAt.toISOString(),
        },
      },
    };
  }

  /**
   * Register new user
   * @param registerDto - Registration data
   * @returns Registration result with OTP sent and user data
   */
  async register(registerDto: RegisterDto) {
    // Create user (this will check for duplicates)
    const user = await this.userService.register(registerDto);

    // Send OTP email
    const otp = await this.emailService.sendRegistrationOTP(
      user.email,
      user.username,
    );

    // Store OTP in database with 2-minute expiry
    await this.otpService.storeOTP(user.uuid, otp, 2, 'registration');

    return {
      success: true,
      message:
        'Registration successful! Please check your email for verification OTP.',
      data: {
        user: {
          uuid: user.uuid,
          username: user.username,
          email: user.email,
          isActive: user.isActive,
          otpVerifiedAt: user.otpVerifiedAt?.toISOString(),
          createdAt: user.createdAt.toISOString(),
          updatedAt: user.updatedAt.toISOString(),
        },
        otpInfo: {
          expiresIn: '2 minutes',
          type: 'registration',
        },
      },
    };
  }

  /**
   * Verify registration OTP
   * @param verifyOtpDto - OTP verification data
   * @returns Verification result
   */
  async verifyRegistrationOTP(verifyOtpDto: RegistrationOTPDto) {
    // Find user by email to get UUID
    const user = await this.userService.findByEmail(verifyOtpDto.email);
    if (!user) {
      throw new NotFoundException('User not found. Please register again.');
    }

    // Verify OTP from database
    const isValid = await this.otpService.verifyOTP(
      user.uuid,
      verifyOtpDto.otp,
      'registration',
    );

    if (!isValid) {
      throw new BadRequestException(
        'Invalid or expired OTP. Please request a new one.',
      );
    }

    try {
      // Activate user account
      const activatedUser = await this.userService.activateUser(
        verifyOtpDto.email,
      );

      // Generate access token for the verified user
      const payload = {
        email: activatedUser.email,
        sub: activatedUser.uuid,
      };
      const accessToken = this.jwtService.sign(payload);

      return {
        success: true,
        message: 'Registration verified successfully!',
        data: {
          accessToken,
          email: verifyOtpDto.email,
          otpVerifiedAt: activatedUser.otpVerifiedAt?.toISOString(),
          user: {
            uuid: activatedUser.uuid,
            username: activatedUser.username,
            email: activatedUser.email,
            isActive: activatedUser.isActive,
            otpVerifiedAt: activatedUser.otpVerifiedAt?.toISOString(),
            createdAt: activatedUser.createdAt.toISOString(),
            updatedAt: activatedUser.updatedAt.toISOString(),
          },
        },
      };
    } catch (error) {
      if (error instanceof NotFoundException) {
        throw new NotFoundException('User not found. Please register again.');
      }
      throw new BadRequestException(
        'Failed to activate account. Please try again.',
      );
    }
  }

  /**
   * Resend registration OTP
   * @param email - User email address
   * @returns Resend result
   */
  async resendRegistrationOTP(email: string) {
    // Find user by email
    const user = await this.userService.findByEmail(email);
    if (!user) {
      throw new NotFoundException('User not found. Please register again.');
    }

    // Generate and send new OTP (no limits)
    const otp = await this.emailService.sendRegistrationOTP(
      user.email,
      user.username,
    );

    // Store new OTP in database with 2-minute expiry
    await this.otpService.storeOTP(user.uuid, otp, 2, 'registration');

    return {
      success: true,
      message: 'New OTP sent successfully! Please check your email.',
      data: {
        email: user.email,
        username: user.username,
        otpInfo: {
          expiresIn: '2 minutes',
          type: 'registration',
        },
      },
    };
  }
}
