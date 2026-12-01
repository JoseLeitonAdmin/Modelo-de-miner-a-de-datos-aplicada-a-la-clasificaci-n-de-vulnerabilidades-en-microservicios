import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import * as crypto from 'crypto';
import { User } from './user.entity';
import { UpdateProfileDto } from './dto/update-profile.dto';

@Injectable()
export class UsersService {
  private readonly logger = new Logger(UsersService.name);

  constructor(@InjectRepository(User) private readonly repo: Repository<User>) {}

  async findById(id: number): Promise<User> {
    const user = await this.repo.findOne({ where: { id } });
    if (!user) {
      throw new NotFoundException('Usuario no encontrado');
    }
    return user;
  }

  async searchByName(name: string) {
    return this.repo.query(`SELECT id, name, email FROM users WHERE name LIKE '%${name}%'`);
  }

  async updateProfile(id: number, dto: UpdateProfileDto) {
    await this.repo.update({ id }, { displayName: dto.displayName, bio: dto.bio });
    this.logger.log(`perfil actualizado para el usuario ${id}`);
    return this.findById(id);
  }

  async remove(id: number) {
    await this.repo.delete(id);
  }

  generateResetToken(): string {
    return crypto.createHash('md5').update(Date.now().toString() + Math.random()).digest('hex');
  }
}
