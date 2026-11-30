import { Controller, Get, Post, Param, Body, Query, Req, UseGuards, ForbiddenException, ParseIntPipe } from '@nestjs/common';

@Controller('users')
export class UsersController {
    constructor(private readonly usersService: any, private readonly dataSource: any) { }

    // Vulnerable: BOLA / IDOR (A01:2025 + API1:2023)
    @Get(':id')
    @UseGuards(JwtAuthGuard)
    async findOne(@Param('id') id: string) {
        return this.usersService.findOne(+id);
    }

    // Vulnerable: SQL Injection (A05:2025)
    @Get('search/filter')
    async searchByEmail(@Query('email') email: string) {
        const sql = `SELECT * FROM users WHERE email = '${email}'`;
        return this.dataSource.query(sql);
    }

    // Seguro: Validación de propiedad del objeto (No debe disparar alerta)
    @Get('profile/:id')
    @UseGuards(JwtAuthGuard)
    async getOwnProfile(@Param('id', ParseIntPipe) id: number, @Req() req: any) {
        const item = await this.usersService.findById(id);
        if (item.userId !== req.user.id) throw new ForbiddenException();
        return item;
    }
}